// Supabase Edge Function: create-order
import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const PRODUCT_PRICE = 229;
const PRODUCT_NAME = "Adhesive Strength Mesh Double-Sided Tape Pack of 2";
const MAX_QTY = 10;
const RATE_LIMIT = 5;
const RATE_WINDOW_SECONDS = 300;
const MAX_BODY_SIZE = 10_000;
const MAX_LANDMARK_LENGTH = 200;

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

function sanitize(v: unknown): string {
  return String(v ?? "").trim().replace(/[<>]/g, "");
}
function validEmail(e: string) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e); }
function validPhone(p: string) { return /^[6-9]\d{9}$/.test(p); }
function validPin(p: string) { return /^\d{6}$/.test(p); }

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

  const salt = Deno.env.get("RATE_LIMIT_SALT");
  if (!salt || salt.length < 32) {
    return json({ error: "Server configuration error" }, 500, origin);
  }

  // Rate limit by platform-provided client IP (best effort, hashed).
  // Supabase gateway supplies x-forwarded-for; client cannot override the
  // platform-appended value in production. If absent, all unknown clients share one bucket.
  const rawIp = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "unknown";
  const ipHash = await sha256Hex(rawIp + salt);

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!supabaseUrl) {
    console.error("Missing environment variable: SUPABASE_URL");
    return json({ error: "Server configuration error" }, 500, origin);
  }
  if (!serviceRoleKey) {
    console.error("Missing environment variable: SUPABASE_SERVICE_ROLE_KEY");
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

  // Use idempotency header as single source
  const idempotencyKey = (req.headers.get("idempotency-key") || "").trim();
  if (idempotencyKey && !/^[a-zA-Z0-9-]{8,64}$/.test(idempotencyKey)) {
    return json({ error: "Invalid idempotency key" }, 400, origin);
  }

  // Validate required fields are strings before sanitizing
  const requiredFields = [
    "customer_name",
    "customer_phone",
    "customer_email",
    "house_building",
    "street_locality",
    "city",
    "state",
    "pincode",
  ] as const;

  for (const field of requiredFields) {
    if (typeof body[field] !== "string") {
      return json({ error: `Invalid ${field}: must be a string` }, 400, origin);
    }
  }

  // Validate quantity
  if (typeof body.quantity !== "number" || !Number.isInteger(body.quantity) || body.quantity < 1 || body.quantity > MAX_QTY) {
    return json({ error: "Invalid quantity" }, 400, origin);
  }

  // Validate optional landmark
  let landmark: string | null = null;
  if (body.landmark !== undefined && body.landmark !== null) {
    if (typeof body.landmark !== "string") {
      return json({ error: "Invalid landmark: must be a string" }, 400, origin);
    }
    const sanitizedLandmark = sanitize(body.landmark);
    if (sanitizedLandmark.length > MAX_LANDMARK_LENGTH) {
      return json({ error: "Landmark too long" }, 400, origin);
    }
    landmark = sanitizedLandmark;
  }

  const customer_name = sanitize(body.customer_name);
  const customer_phone = sanitize(body.customer_phone);
  const customer_email = sanitize(body.customer_email).toLowerCase();
  const house_building = sanitize(body.house_building);
  const street_locality = sanitize(body.street_locality);
  const city = sanitize(body.city);
  const state = sanitize(body.state);
  const pincode = sanitize(body.pincode);
  const quantity = body.quantity;

  if (!customer_name || customer_name.length > 100) return json({ error: "Invalid name" }, 400, origin);
  if (!validPhone(customer_phone)) return json({ error: "Invalid phone" }, 400, origin);
  if (!validEmail(customer_email)) return json({ error: "Invalid email" }, 400, origin);
  if (!house_building || house_building.length > 200) return json({ error: "Invalid house/building" }, 400, origin);
  if (!street_locality || street_locality.length > 200) return json({ error: "Invalid street/locality" }, 400, origin);
  if (!city || city.length > 100) return json({ error: "Invalid city" }, 400, origin);
  if (!state || state.length > 100) return json({ error: "Invalid state" }, 400, origin);
  if (!validPin(pincode)) return json({ error: "Invalid PIN code" }, 400, origin);

  const unit_price = PRODUCT_PRICE;
  const total_amount = unit_price * quantity;

  // Idempotency: if key exists, verify same details (including landmark); otherwise return existing
  if (idempotencyKey) {
    const { data: existing } = await supabase
      .from("orders")
      .select("order_number,total_amount,customer_name,customer_phone,customer_email,house_building,street_locality,landmark,city,state,pincode,quantity")
      .eq("idempotency_key", idempotencyKey)
      .maybeSingle();

    if (existing) {
      const same =
        existing.customer_name === customer_name &&
        existing.customer_phone === customer_phone &&
        existing.customer_email === customer_email &&
        existing.house_building === house_building &&
        existing.street_locality === street_locality &&
        existing.landmark === landmark &&
        existing.city === city &&
        existing.state === state &&
        existing.pincode === pincode &&
        existing.quantity === quantity;
      if (!same) {
        return json({ error: "Idempotency key reuse with different details" }, 409, origin);
      }
      return json({ order_number: existing.order_number, total_amount: existing.total_amount, currency: "INR" }, 200, origin);
    }
  }

  // Generate order number with retry loop for uniqueness
  let order_number = "";
  let inserted = false;
  let insertError: any = null;
  for (let attempt = 0; attempt < 5; attempt++) {
    order_number = `DAILO-${Date.now()}-${Math.floor(Math.random() * 1_000_000)}`;

    const { error } = await supabase.from("orders").insert({
      order_number,
      idempotency_key: idempotencyKey || null,
      customer_name,
      customer_phone,
      customer_email,
      house_building,
      street_locality,
      landmark,
      city,
      state,
      pincode,
      product_name: PRODUCT_NAME,
      quantity,
      unit_price,
      total_amount,
      payment_status: "pending",
      fulfilment_status: "awaiting_bhunel_order",
    });

    if (!error) {
      inserted = true;
      insertError = null;
      break;
    }
    if (error.code === "23505" && error.message.includes("order_number")) {
      insertError = error;
      continue; // retry with new order number
    }
    insertError = error;
    break;
  }

  if (!inserted) {
    // All retries exhausted (unique violations on order_number) or other error
    if (insertError && insertError.code === "23505" && insertError.message.includes("order_number")) {
      console.error("Order number generation exhausted retries");
      return json({ error: "Unable to create order" }, 500, origin);
    }
    // Other insert error (including idempotency_key conflict) handled below
  }

  if (insertError) {
    // Unique violation on idempotency key (concurrent) -> fetch existing and compare ALL details
    if (idempotencyKey && insertError.code === "23505" && insertError.message.includes("idempotency_key")) {
      const { data: existing } = await supabase
        .from("orders")
        .select("order_number,total_amount,customer_name,customer_phone,customer_email,house_building,street_locality,landmark,city,state,pincode,quantity")
        .eq("idempotency_key", idempotencyKey)
        .maybeSingle();

      if (existing) {
        const same =
          existing.customer_name === customer_name &&
          existing.customer_phone === customer_phone &&
          existing.customer_email === customer_email &&
          existing.house_building === house_building &&
          existing.street_locality === street_locality &&
          existing.landmark === landmark &&
          existing.city === city &&
          existing.state === state &&
          existing.pincode === pincode &&
          existing.quantity === quantity;
        if (!same) {
          return json({ error: "Idempotency key reuse with different details" }, 409, origin);
        }
        return json({ order_number: existing.order_number, total_amount: existing.total_amount, currency: "INR" }, 200, origin);
      }
    }
    console.error("Order insert failed:", { code: insertError.code, message: insertError.message, hint: insertError.hint });
    return json({ error: "Unable to create order" }, 500, origin);
  }

  if (!inserted || !order_number) {
    console.error("Order creation did not complete successfully");
    return json({ error: "Unable to create order" }, 500, origin);
  }

  return json({ order_number, total_amount, currency: "INR" }, 201, origin);
});
