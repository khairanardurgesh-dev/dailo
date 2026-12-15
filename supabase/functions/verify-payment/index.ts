// Supabase Edge Function: verify-payment
// Server-side verification of Razorpay payment signatures. Never trusts
// frontend claims; promotes an order to paid only via mark_order_paid RPC.
import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const RATE_LIMIT = 10;
const RATE_WINDOW_SECONDS = 300;
const MAX_BODY_SIZE = 10_000;
const RAZORPAY_API_TIMEOUT_MS = 10_000;
const RAZORPAY_ORDERS_URL = "https://api.razorpay.com/v1/orders";

const ALLOWED_ORIGIN = Deno.env.get("ALLOWED_ORIGIN") ?? "";
const ALLOW_DEV_ORIGINS = Deno.env.get("ALLOW_DEV_ORIGINS") === "true";
const DEV_ORIGINS = ALLOW_DEV_ORIGINS ? ["http://localhost:5173", "http://127.0.0.1:5173"] : [];

function isOriginAllowed(origin: string | null): boolean {
  if (!origin) return true;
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
async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
  return Array.from(new Uint8Array(sig)).map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function razorpayFetch(url: string, keyId: string, keySecret: string) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), RAZORPAY_API_TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      headers: { Authorization: `Basic ${btoa(`${keyId}:${keySecret}`)}` },
    });
    const body = await res.json().catch(() => null);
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

  const contentType = req.headers.get("content-type") ?? "";
  if (contentType.split(";")[0].trim().toLowerCase() !== "application/json")
    return json({ error: "Content-Type must be application/json" }, 415, origin);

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
      if (total > MAX_BODY_SIZE) { reader.cancel(); return json({ error: "Request body too large" }, 413, origin); }
      bodyText += decoder.decode(value, { stream: true });
    }
    bodyText += decoder.decode();
  } catch {
    return json({ error: "Failed to read request body" }, 400, origin);
  }
  let body: any;
  try { body = JSON.parse(bodyText); } catch { return json({ error: "Invalid JSON" }, 400, origin); }
  if (body === null || Array.isArray(body) || typeof body !== "object") return json({ error: "Invalid body" }, 400, origin);

  const razorpayOrderId = typeof body.razorpay_order_id === "string" ? body.razorpay_order_id.trim() : "";
  const razorpayPaymentId = typeof body.razorpay_payment_id === "string" ? body.razorpay_payment_id.trim() : "";
  const razorpaySignature = typeof body.razorpay_signature === "string" ? body.razorpay_signature.trim() : "";
  const orderIdInput = typeof body.order_id === "string" ? body.order_id.trim() : "";
  const orderNumberInput = typeof body.order_number === "string" ? body.order_number.trim() : "";

  if (!razorpayOrderId || !razorpayPaymentId || !razorpaySignature) return json({ error: "Missing payment fields" }, 400, origin);
  if (!orderIdInput && !orderNumberInput) return json({ error: "order_id or order_number required" }, 400, origin);
  if (orderIdInput && !/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(orderIdInput))
    return json({ error: "Invalid order_id" }, 400, origin);

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const razorpayKeyId = Deno.env.get("RAZORPAY_KEY_ID");
  const razorpayKeySecret = Deno.env.get("RAZORPAY_KEY_SECRET");
  const salt = Deno.env.get("RATE_LIMIT_SALT");
  if (!supabaseUrl || !serviceRoleKey || !razorpayKeyId || !razorpayKeySecret || !salt || salt.length < 32)
    return json({ error: "Server configuration error" }, 500, origin);

  const supabase = createClient(supabaseUrl, serviceRoleKey);
  const rawIp = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "unknown";
  const ipHash = await sha256Hex(`verify-payment:${rawIp}:${salt}`);
  const { data: allowed, error: rlErr } = await supabase.rpc("check_rate_limit", {
    p_key: ipHash, p_limit: RATE_LIMIT, p_window_seconds: RATE_WINDOW_SECONDS,
  });
  if (rlErr) return json({ error: "Server error" }, 500, origin);
  if (allowed === false) return json({ error: "Too many requests" }, 429, origin);

  const expected = await hmacSha256Hex(razorpayKeySecret, `${razorpayOrderId}|${razorpayPaymentId}`);
  if (expected !== razorpaySignature) return json({ error: "Invalid signature" }, 400, origin);

  let q = supabase.from("orders").select("id,order_number,total_amount,razorpay_order_id,payment_status");
  q = orderIdInput ? q.eq("id", orderIdInput) : q.eq("order_number", orderNumberInput);
  const { data: order, error: orderErr } = await q.maybeSingle();
  if (orderErr || !order) return json({ error: "Order not found" }, 404, origin);
  if (order.razorpay_order_id !== razorpayOrderId) return json({ error: "Order mismatch" }, 400, origin);

  const { status, body: rzpOrder } = await razorpayFetch(`${RAZORPAY_ORDERS_URL}/${razorpayOrderId}`, razorpayKeyId, razorpayKeySecret);
  if (status !== 200 || !rzpOrder || rzpOrder.receipt !== order.order_number || Number(rzpOrder.amount) !== Number(order.total_amount) * 100)
    return json({ error: "Payment validation failed" }, 400, origin);

  const { data, error: rpcErr } = await supabase.rpc("mark_order_paid", {
    p_order_id: order.id,
    p_razorpay_order_id: razorpayOrderId,
    p_razorpay_payment_id: razorpayPaymentId,
    p_amount_paise: Number(order.total_amount) * 100,
    p_currency: "INR",
    p_provider_payment_status: "captured",
    p_payment_method: "razorpay",
  });
  if (rpcErr) return json({ error: "Unable to update payment status" }, 500, origin);
  const outcome = Array.isArray(data) ? String(data[0]?.outcome ?? "") : String((data as any)?.outcome ?? "");
  if (outcome !== "paid" && outcome !== "already_paid") return json({ error: "Payment not captured" }, 409, origin);

  return json({ success: true, order_number: order.order_number, payment_status: "paid" }, 200, origin);
});
