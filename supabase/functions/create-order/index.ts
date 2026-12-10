// Supabase Edge Function: create-order
import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const PRODUCT_PRICE = 229;
const PRODUCT_NAME = "Adhesive Strength Mesh Double-Sided Tape Pack of 2";
const MAX_QTY = 10;
const RATE_LIMIT = 5;
const RATE_WINDOW_SECONDS = 300;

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

  const contentLength = Number(req.headers.get("content-length") ?? 0);
  if (contentLength > 10_000) return json({ error: "Request too large" }, 413, origin);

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
  if (rlErr || allowed === false) {
    return json({ error: "Too many requests" }, 429, origin);
  }

  let body: any;
  try { body = await req.json(); } catch { return json({ error: "Invalid JSON" }, 400, origin); }

  const idempotencyKey = (req.headers.get("idempotency-key") || body.idempotency_key || "").trim();
  if (idempotencyKey && !/^[a-zA-Z0-9-]{8,64}$/.test(idempotencyKey)) {
    return json({ error: "Invalid idempotency key" }, 400, origin);
  }

  const customer_name = sanitize(body.customer_name);
  const customer_phone = sanitize(body.customer_phone);
  const customer_email = sanitize(body.customer_email).toLowerCase();
  const house_building = sanitize(body.house_building);
  const street_locality = sanitize(body.street_locality);
  const landmark = body.landmark ? sanitize(body.landmark) : null;
  const city = sanitize(body.city);
  const state = sanitize(body.state);
  const pincode = sanitize(body.pincode);
  const quantity = Number(body.quantity);

  if (!customer_name || customer_name.length > 100) return json({ error: "Invalid name" }, 400, origin);
  if (!validPhone(customer_phone)) return json({ error: "Invalid phone" }, 400, origin);
  if (!validEmail(customer_email)) return json({ error: "Invalid email" }, 400, origin);
  if (!house_building || house_building.length > 200) return json({ error: "Invalid house/building" }, 400, origin);
  if (!street_locality || street_locality.length > 200) return json({ error: "Invalid street/locality" }, 400, origin);
  if (!city || city.length > 100) return json({ error: "Invalid city" }, 400, origin);
  if (!state || state.length > 100) return json({ error: "Invalid state" }, 400, origin);
  if (!validPin(pincode)) return json({ error: "Invalid PIN code" }, 400, origin);
  if (!Number.isInteger(quantity) || quantity < 1 || quantity > MAX_QTY) {
    return json({ error: "Invalid quantity" }, 400, origin);
  }

  const unit_price = PRODUCT_PRICE;
  const total_amount = unit_price * quantity;

  // Idempotency: if key exists, verify same details; otherwise return existing
  if (idempotencyKey) {
    const { data: existing } = await supabase
      .from("orders")
      .select("order_number,total_amount,customer_name,customer_phone,customer_email,house_building,street_locality,city,state,pincode,quantity")
      .eq("idempotency_key", idempotencyKey)
      .maybeSingle();

    if (existing) {
      const same =
        existing.customer_name === customer_name &&
        existing.customer_phone === customer_phone &&
        existing.customer_email === customer_email &&
        existing.house_building === house_building &&
        existing.street_locality === street_locality &&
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

  const order_number = `DAILO-${Date.now()}-${Math.floor(Math.random() * 1000)}`;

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

  if (error) {
    // Unique violation on idempotency key (concurrent) -> fetch existing
    if (idempotencyKey && error.code === "23505") {
      const { data: existing } = await supabase
        .from("orders")
        .select("order_number,total_amount")
        .eq("idempotency_key", idempotencyKey)
        .maybeSingle();
      if (existing) return json({ order_number: existing.order_number, total_amount: existing.total_amount, currency: "INR" }, 200, origin);
    }
    console.error("Order insert failed:", { code: error.code, message: error.message, hint: error.hint });
    return json({ error: "Unable to create order" }, 500, origin);
  }

  return json({ order_number, total_amount, currency: "INR" }, 201, origin);
});
