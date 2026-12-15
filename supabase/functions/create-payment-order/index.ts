// Supabase Edge Function: create-payment-order
// Creates (or returns the existing) Razorpay order for an existing DAILO
// order. Database claim/authorization/outcome RPCs from migration 0006
// (#1 claim, #2 search record, #15 one-time POST authorization, #3 outcome)
// are the system of record; this function never trusts browser-supplied
// amounts or order numbers.
import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const RATE_LIMIT = 5;
const RATE_WINDOW_SECONDS = 300;
const MAX_BODY_SIZE = 10_000;
const CLAIM_LEASE_SECONDS = 120;
const MAX_UNCERTAIN_CYCLES = 5;
const RAZORPAY_API_TIMEOUT_MS = 10_000;
const RAZORPAY_ORDERS_URL = "https://api.razorpay.com/v1/orders";

const ALLOWED_ORIGIN = Deno.env.get("ALLOWED_ORIGIN") ?? "";
const ALLOW_DEV_ORIGINS = Deno.env.get("ALLOW_DEV_ORIGINS") === "true";
const DEV_ORIGINS = ALLOW_DEV_ORIGINS ? ["http://localhost:5173", "http://127.0.0.1:5173"] : [];

function isOriginAllowed(origin: string | null): boolean {
  if (!origin) return true; // non-browser clients
  if (DEV_ORIGINS.includes(origin)) return true;
  if (ALLOWED_ORIGIN && origin === ALLOWED_ORIGIN) return true;
  return false;
}

function corsHeaders(origin: string | null) {
  const allowed = isOriginAllowed(origin) ? (origin ?? ALLOWED_ORIGIN) : "";
  return {
    "Access-Control-Allow-Origin": allowed,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "content-type, idempotency-key, apikey, authorization, x-client-info",
    "Vary": "Origin",
  };
}

function json(data: unknown, status = 200, origin: string | null = null) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...corsHeaders(origin) },
  });
}

async function sha256Hex(input: string) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

type RpcResult = Record<string, unknown>;

async function callRpc(
  supabase: any,
  name: string,
  args: Record<string, unknown>,
): Promise<RpcResult> {
  const { data, error } = await supabase.rpc(name, args);
  if (error) {
    const message = String(error.message ?? "");
    const err = new Error(message);
    (err as any).rpcName = name;
    throw err;
  }
  const rows = Array.isArray(data) ? data : [];
  return (rows[0] ?? {}) as RpcResult;
}

function isStaleClaimError(err: unknown): boolean {
  return err instanceof Error && err.message.includes("stale_creation_claim");
}

async function razorpayFetch(
  url: string,
  init: RequestInit,
  keyId: string,
  keySecret: string,
): Promise<{ status: number; body: any }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), RAZORPAY_API_TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      ...init,
      signal: controller.signal,
      headers: {
        ...(init.headers ?? {}),
        "Authorization": `Basic ${btoa(`${keyId}:${keySecret}`)}`,
        "Content-Type": "application/json",
      },
    });
    let body: any = null;
    try {
      body = await res.json();
    } catch {
      body = null;
    }
    return { status: res.status, body };
  } finally {
    clearTimeout(timer);
  }
}

serve(async (req) => {
  const origin = req.headers.get("origin");

  if (req.method === "OPTIONS") {
    if (!isOriginAllowed(origin)) return new Response(null, { status: 403 });
    return new Response(null, { status: 204, headers: corsHeaders(origin) });
  }
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405, origin);

  if (!isOriginAllowed(origin)) return json({ error: "Origin not allowed" }, 403, origin);

  // Require application/json content type (allow parameters like charset)
  const contentType = req.headers.get("content-type") ?? "";
  const mediaType = contentType.split(";")[0].trim().toLowerCase();
  if (mediaType !== "application/json") {
    return json({ error: "Content-Type must be application/json" }, 415, origin);
  }

  // Read body with bounded stream to enforce size limit
  let bodyText = "";
  try {
    const reader = req.body?.getReader();
    if (!reader) return json({ error: "Empty request body" }, 400, origin);
    const decoder = new TextDecoder();
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > MAX_BODY_SIZE) {
        reader.cancel();
        return json({ error: "Request body too large" }, 413, origin);
      }
      bodyText += decoder.decode(value, { stream: true });
    }
    bodyText += decoder.decode(); // flush
  } catch {
    return json({ error: "Failed to read request body" }, 400, origin);
  }

  let body: any;
  try {
    body = JSON.parse(bodyText);
  } catch {
    return json({ error: "Invalid JSON" }, 400, origin);
  }

  // Validate body is a non-null, non-array object
  if (body === null || Array.isArray(body) || typeof body !== "object") {
    return json({ error: "Request body must be a JSON object" }, 400, origin);
  }

  // Idempotency key required (same format rule as create-order). Duplicate
  // payment-order requests are made safe by the database claim sequence
  // below; the key is validated for request hygiene.
  const idempotencyKey = (req.headers.get("idempotency-key") || "").trim();
  if (!/^[a-zA-Z0-9-]{8,64}$/.test(idempotencyKey)) {
    return json({ error: "Invalid idempotency key" }, 400, origin);
  }

  // Accept order_id (preferred) or order_number; never trust amounts or
  // order numbers as payment values -- both are only used to locate the
  // stored order, whose amount is computed server-side.
  const orderIdInput = body.order_id;
  const orderNumberInput = body.order_number;
  if (orderIdInput !== undefined && orderIdInput !== null && typeof orderIdInput !== "string") {
    return json({ error: "Invalid order_id" }, 400, origin);
  }
  if (orderNumberInput !== undefined && orderNumberInput !== null && typeof orderNumberInput !== "string") {
    return json({ error: "Invalid order_number" }, 400, origin);
  }
  const orderId = typeof orderIdInput === "string" && orderIdInput.trim() ? orderIdInput.trim() : null;
  const orderNumber = typeof orderNumberInput === "string" && orderNumberInput.trim() ? orderNumberInput.trim() : null;
  if (!orderId && !orderNumber) {
    return json({ error: "order_id is required" }, 400, origin);
  }
  if (orderId && !/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(orderId)) {
    return json({ error: "Invalid order_id" }, 400, origin);
  }

  const salt = Deno.env.get("RATE_LIMIT_SALT");
  if (!salt || salt.length < 32) {
    return json({ error: "Server configuration error" }, 500, origin);
  }

  // Rate limit by platform-provided client IP (best effort, hashed), in its
  // own bucket separate from create-order.
  const rawIp = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "unknown";
  const ipHash = await sha256Hex(`create-payment-order:${rawIp}:${salt}`);

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const razorpayKeyId = Deno.env.get("RAZORPAY_KEY_ID");
  const razorpayKeySecret = Deno.env.get("RAZORPAY_KEY_SECRET");
  if (!supabaseUrl || !serviceRoleKey || !razorpayKeyId || !razorpayKeySecret) {
    console.error("Missing required environment variable(s) for create-payment-order");
    return json({ error: "Server configuration error" }, 500, origin);
  }
  const supabase = createClient(supabaseUrl, serviceRoleKey);

  const { data: allowed, error: rlErr } = await supabase.rpc("check_rate_limit", {
    p_key: ipHash,
    p_limit: RATE_LIMIT,
    p_window_seconds: RATE_WINDOW_SECONDS,
  });
  if (rlErr) {
    console.error("Rate limit RPC error:", rlErr);
    return json({ error: "Server error" }, 500, origin);
  }
  if (allowed === false) {
    return json({ error: "Too many requests" }, 429, origin);
  }

  try {
    // Retrieve and validate the stored order server-side.
    let orderQuery = supabase
      .from("orders")
      .select("id,order_number,total_amount,payment_status,razorpay_order_id,razorpay_creation_status,idempotency_key");
    orderQuery = orderId ? orderQuery.eq("id", orderId) : orderQuery.eq("order_number", orderNumber);
    const { data: order, error: orderErr } = await orderQuery.maybeSingle();
    if (orderErr) {
      console.error("Order lookup failed:", orderErr);
      return json({ error: "Unable to initialize payment" }, 500, origin);
    }
    if (!order) {
      return json({ error: "Order not found" }, 404, origin);
    }
    // Bind the order to the caller's idempotency key: the stored key must
    // match exactly, otherwise respond exactly as for an unknown order.
    if (!order.idempotency_key || order.idempotency_key !== idempotencyKey) {
      return json({ error: "Order not found" }, 404, origin);
    }
    if (orderId && orderNumber && order.order_number !== orderNumber) {
      return json({ error: "Order identifiers do not match" }, 400, origin);
    }
    if (order.payment_status !== "pending" && order.payment_status !== "failed") {
      return json({ error: "Order cannot be paid in its current state" }, 409, origin);
    }
    const storedOrderId = String(order.id);
    const receipt = String(order.order_number ?? "");
    const totalAmount = order.total_amount;
    if (!receipt || typeof totalAmount !== "number" || !Number.isInteger(totalAmount) || totalAmount <= 0) {
      return json({ error: "Unable to initialize payment" }, 500, origin);
    }
    // orders.total_amount is stored in rupees; Razorpay amounts are paise.
    const amountPaise = totalAmount * 100;

    const success = (razorpayOrderId: string) =>
      json(
        {
          razorpay_order_id: razorpayOrderId,
          amount: amountPaise,
          currency: "INR",
          key_id: razorpayKeyId,
        },
        200,
        origin,
      );

    const claimToken = crypto.randomUUID();

    // RPC #1: claim creation (or report already_created / in_progress / quarantined).
    const claim = await callRpc(supabase, "claim_razorpay_order_creation", {
      p_order_id: storedOrderId,
      p_claim_token: claimToken,
      p_lease_seconds: CLAIM_LEASE_SECONDS,
      p_max_uncertain_cycles: MAX_UNCERTAIN_CYCLES,
    });
    const claimOutcome = String(claim.outcome ?? "");

    if (claimOutcome === "already_created") {
      const { data: fresh, error: freshErr } = await supabase
        .from("orders")
        .select("razorpay_order_id,payment_status")
        .eq("id", storedOrderId)
        .maybeSingle();
      if (freshErr || !fresh) {
        console.error("already_created but order re-fetch failed");
        return json({ error: "Unable to initialize payment" }, 500, origin);
      }
      if (fresh.payment_status !== "pending" && fresh.payment_status !== "failed") {
        return json({ error: "Order cannot be paid in its current state" }, 409, origin);
      }
      if (!fresh.razorpay_order_id) {
        console.error("already_created but no Razorpay order id persisted");
        return json({ error: "Unable to initialize payment" }, 500, origin);
      }
      return success(String(fresh.razorpay_order_id));
    }
    if (claimOutcome === "in_progress") {
      return json({ error: "Payment initialization in progress, please retry shortly" }, 409, origin);
    }
    if (claimOutcome === "quarantined") {
      return json({ error: "Unable to initialize payment" }, 409, origin);
    }
    if (claimOutcome !== "claimed" || !claim.attempt_id) {
      console.error("Unexpected claim outcome:", claimOutcome);
      return json({ error: "Unable to initialize payment" }, 500, origin);
    }
    const attemptId = String(claim.attempt_id);

    // Recovery search (only when RPC #15 requires it): exact receipt match.
    const runSearchAndRecord = async (): Promise<{ result: "found" | "not_found" | "inconclusive"; observedId: string | null }> => {
      try {
        const url = `${RAZORPAY_ORDERS_URL}?receipt=${encodeURIComponent(receipt)}`;
        const { status, body: searchBody } = await razorpayFetch(url, { method: "GET" }, razorpayKeyId, razorpayKeySecret);
        if (status !== 200 || !searchBody || !Array.isArray(searchBody.items)) {
          await callRpc(supabase, "record_creation_search", {
            p_order_id: storedOrderId,
            p_attempt_id: attemptId,
            p_claim_token: claimToken,
            p_search_result: "inconclusive",
            p_observed_razorpay_order_id: null,
          });
          return { result: "inconclusive", observedId: null };
        }
        const exact = searchBody.items.filter(
          (item: any) => item && typeof item.id === "string" && item.receipt === receipt,
        );
        if (exact.length === 0) {
          await callRpc(supabase, "record_creation_search", {
            p_order_id: storedOrderId,
            p_attempt_id: attemptId,
            p_claim_token: claimToken,
            p_search_result: "not_found",
            p_observed_razorpay_order_id: null,
          });
          return { result: "not_found", observedId: null };
        }
        exact.sort((a: any, b: any) => Number(a.created_at ?? 0) - Number(b.created_at ?? 0));
        const observedId = String(exact[0].id);
        await callRpc(supabase, "record_creation_search", {
          p_order_id: storedOrderId,
          p_attempt_id: attemptId,
          p_claim_token: claimToken,
          p_search_result: "found",
          p_observed_razorpay_order_id: observedId,
        });
        return { result: "found", observedId };
      } catch (err) {
        if (isStaleClaimError(err)) throw err;
        console.error("Receipt search failed:", err);
        // Best effort: persist inconclusive so the attempt stays evidence-bound.
        try {
          await callRpc(supabase, "record_creation_search", {
            p_order_id: storedOrderId,
            p_attempt_id: attemptId,
            p_claim_token: claimToken,
            p_search_result: "inconclusive",
            p_observed_razorpay_order_id: null,
          });
        } catch {
          // Lease may have expired; surfaced by the inconclusive handling below.
        }
        return { result: "inconclusive", observedId: null };
      }
    };

    const recordOutcome = async (
      outcome: string,
      razorpayOrderId: string | null,
      errorDetail: string | null,
    ): Promise<string> => {
      const res = await callRpc(supabase, "record_razorpay_creation_outcome", {
        p_order_id: storedOrderId,
        p_attempt_id: attemptId,
        p_claim_token: claimToken,
        p_outcome: outcome,
        p_razorpay_order_id: razorpayOrderId,
        p_error_detail: errorDetail,
      });
      return String(res.outcome ?? "");
    };

    // Authorize the single POST; loop once through search recovery if required.
    for (let round = 0; round < 2; round++) {
      const auth = await callRpc(supabase, "authorize_razorpay_creation_post", {
        p_order_id: storedOrderId,
        p_attempt_id: attemptId,
        p_claim_token: claimToken,
      });
      const authOutcome = String(auth.outcome ?? "");

      if (authOutcome === "authorized") {
        // Single authorized POST to the Razorpay Orders API.
        let postStatus: number;
        let postBody: any = null;
        let postError: unknown = null;
        try {
          const resp = await razorpayFetch(
            RAZORPAY_ORDERS_URL,
            {
              method: "POST",
              body: JSON.stringify({
                amount: amountPaise,
                currency: "INR",
                receipt,
                payment_capture: 1,
              }),
            },
            razorpayKeyId,
            razorpayKeySecret,
          );
          postStatus = resp.status;
          postBody = resp.body;
        } catch (err) {
          postStatus = 0;
          postError = err;
        }

        const rzpId = postBody && typeof postBody.id === "string" ? postBody.id : null;
        const respAmount = postBody && postBody.amount !== undefined ? Number(postBody.amount) : null;
        const respReceipt = postBody && typeof postBody.receipt === "string" ? postBody.receipt : null;

        if (postStatus === 200 && rzpId && respAmount === amountPaise && respReceipt === receipt) {
          let recorded: string;
          try {
            recorded = await recordOutcome("created", rzpId, null);
          } catch (err) {
            console.error("Creation outcome recording failed:", err);
            return json({ error: "Payment initialization pending, please retry shortly" }, 502, origin);
          }
          if (recorded === "created") {
            return success(rzpId);
          }
          console.error("Creation outcome recording returned:", recorded);
          return json({ error: "Payment initialization pending, please retry shortly" }, 502, origin);
        }

        const errText = String(postBody?.error?.description ?? postBody?.error?.code ?? "");
        // 'rejected' only when the response definitively establishes that no
        // order was created (authentication/endpoint failures are refused
        // before processing). Every other 4xx or 5xx response -- including
        // duplicate-receipt errors -- is ambiguous and goes to 'uncertain',
        // so recovery searches by receipt before any further POST.
        const definitiveRejection =
          postError === null && (postStatus === 401 || postStatus === 403 || postStatus === 404);
        if (definitiveRejection) {
          await recordOutcome("rejected", null, `provider_http_${postStatus}`);
          return json({ error: "Unable to initialize payment" }, 502, origin);
        }

        // Network error, timeout, 5xx, ambiguous 4xx, or malformed/mismatched
        // success: the provider may have created the order. Persist uncertain;
        // recovery searches first.
        console.error("Razorpay order creation uncertain:", postStatus, postError ?? errText);
        await recordOutcome("uncertain", null, `provider_uncertain_${postStatus}`);
        return json({ error: "Payment initialization pending, please retry shortly" }, 502, origin);
      }

      if (authOutcome === "adopt_only") {
        // Persisted 'found' evidence exists: adopt that order, never POST.
        const search = await runSearchAndRecord();
        if (search.result !== "found" || !search.observedId) {
          return json({ error: "Payment initialization pending, please retry shortly" }, 502, origin);
        }
        const recorded = await recordOutcome("recovered", search.observedId, null);
        if (recorded === "recovered") {
          return success(search.observedId);
        }
        console.error("Recovery outcome recording returned:", recorded);
        return json({ error: "Payment initialization pending, please retry shortly" }, 502, origin);
      }

      if (authOutcome === "search_required") {
        const search = await runSearchAndRecord();
        if (search.result === "inconclusive") {
          return json({ error: "Payment initialization pending, please retry shortly" }, 503, origin);
        }
        if (search.result === "found" && search.observedId) {
          // Adopt the existing provider order; never create a second one.
          const recorded = await recordOutcome("recovered", search.observedId, null);
          if (recorded === "recovered") {
            return success(search.observedId);
          }
          console.error("Recovery outcome recording returned:", recorded);
          return json({ error: "Payment initialization pending, please retry shortly" }, 502, origin);
        }
        continue; // not_found recorded: next round authorize permits the POST
      }

      if (authOutcome === "search_inconclusive") {
        return json({ error: "Payment initialization pending, please retry shortly" }, 503, origin);
      }

      if (authOutcome === "already_consumed") {
        return json({ error: "Payment initialization in progress, please retry shortly" }, 409, origin);
      }

      console.error("Unexpected authorize outcome:", authOutcome);
      return json({ error: "Unable to initialize payment" }, 500, origin);
    }

    return json({ error: "Payment initialization pending, please retry shortly" }, 502, origin);
  } catch (err) {
    if (isStaleClaimError(err)) {
      return json({ error: "Payment initialization in progress, please retry shortly" }, 409, origin);
    }
    console.error("create-payment-order failed:", err);
    return json({ error: "Unable to initialize payment" }, 500, origin);
  }
});
