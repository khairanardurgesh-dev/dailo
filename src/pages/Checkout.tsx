import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Link } from "react-router-dom";
import { supabase } from "../lib/supabase";
import { pricing, formatPrice } from "../config/pricing";

const IDEMPOTENCY_STORAGE_KEY = "dailo_checkout_idempotency_v2";

function newKey() {
  if (typeof crypto !== "undefined" && crypto.randomUUID) return crypto.randomUUID();
  return `key-${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

async function sha256Hex(input: string) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function sanitize(v: unknown): string {
  return String(v ?? "").trim().replace(/[<>]/g, "");
}

function canonicalPayload(form: any, qty: number) {
  return {
    customer_name: sanitize(form.customer_name),
    customer_phone: sanitize(form.customer_phone),
    customer_email: sanitize(form.customer_email).toLowerCase(),
    house_building: sanitize(form.house_building),
    street_locality: sanitize(form.street_locality),
    landmark: form.landmark ? sanitize(form.landmark) : null,
    city: sanitize(form.city),
    state: sanitize(form.state),
    pincode: sanitize(form.pincode),
    quantity: Number(qty),
  };
}

async function getIdempotencyKey(payload: ReturnType<typeof canonicalPayload>) {
  const fingerprint = await sha256Hex(JSON.stringify(payload));
  try {
    const raw = sessionStorage.getItem(IDEMPOTENCY_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed && parsed.v === 2 && parsed.fingerprint === fingerprint && typeof parsed.key === "string") {
        return parsed.key;
      }
    }
  } catch {
    // ignore corrupt storage
  }
  const key = newKey();
  sessionStorage.setItem(IDEMPOTENCY_STORAGE_KEY, JSON.stringify({ v: 2, fingerprint, key }));
  return key;
}

declare global {
  interface Window {
    Razorpay?: any;
  }
}

function loadRazorpayScript(): Promise<boolean> {
  return new Promise((resolve) => {
    if (window.Razorpay) return resolve(true);
    const existing = document.querySelector('script[src="https://checkout.razorpay.com/v1/checkout.js"]');
    if (existing) {
      existing.addEventListener("load", () => resolve(true));
      existing.addEventListener("error", () => resolve(false));
      return;
    }
    const script = document.createElement("script");
    script.src = "https://checkout.razorpay.com/v1/checkout.js";
    script.async = true;
    script.onload = () => resolve(true);
    script.onerror = () => resolve(false);
    document.body.appendChild(script);
  });
}

export default function Checkout() {
  const [params] = useSearchParams();
  const [qty, setQty] = useState(Math.max(1, Number(params.get("qty") || 1)));
  const [form, setForm] = useState({
    customer_name: "",
    customer_phone: "",
    customer_email: "",
    house_building: "",
    street_locality: "",
    landmark: "",
    city: "",
    state: "",
    pincode: "",
  });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<{ order_number: string; total_amount: number; paid: boolean } | null>(null);

  // Legacy dailo_checkout_idempotency_key is intentionally ignored.

  function update(field: string, value: string) {
    setForm((prev) => ({ ...prev, [field]: value }));
  }

  function valid() {
    if (!form.customer_name.trim()) return "Full name is required";
    if (!/^[6-9]\d{9}$/.test(form.customer_phone)) return "Invalid mobile number";
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(form.customer_email)) return "Invalid email";
    if (!form.house_building.trim()) return "House/flat/building is required";
    if (!form.street_locality.trim()) return "Street/area/locality is required";
    if (!form.city.trim()) return "City is required";
    if (!form.state.trim()) return "State is required";
    if (!/^\d{6}$/.test(form.pincode)) return "Invalid PIN code";
    if (!Number.isInteger(qty) || qty < 1 || qty > 10) return "Invalid quantity";
    return "";
  }

  async function verifyPayment(orderNumber: string, rzpOrderId: string, rzpPaymentId: string, rzpSignature: string) {
    if (!supabase) throw new Error("Supabase not configured");
    const { data, error: err } = await supabase.functions.invoke("verify-payment", {
      body: {
        order_number: orderNumber,
        razorpay_order_id: rzpOrderId,
        razorpay_payment_id: rzpPaymentId,
        razorpay_signature: rzpSignature,
      },
    });
    if (err) throw new Error(err.message || "Verification failed");
    if (!data?.success) throw new Error("Payment not verified");
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (loading) return;
    const v = valid();
    if (v) { setError(v); return; }
    if (!supabase) { setError("Supabase not configured"); return; }
    setLoading(true); setError("");
    try {
      const payload = canonicalPayload(form, qty);
      const key = await getIdempotencyKey(payload);
      const { data: orderData, error: orderErr } = await supabase.functions.invoke("create-order", {
        body: payload,
        headers: { "idempotency-key": key },
      });
      if (orderErr) throw new Error(orderErr.message || "Failed to create order");

      const orderNumber = orderData.order_number;
      const totalAmount = orderData.total_amount;

      const { data: payData, error: payErr } = await supabase.functions.invoke("create-payment-order", {
        body: { order_number: orderNumber },
        headers: { "idempotency-key": key },
      });
      if (payErr) throw new Error(payErr.message || "Failed to initialize payment");

      const loaded = await loadRazorpayScript();
      if (!loaded || !window.Razorpay) throw new Error("Failed to load Razorpay Checkout");

      await new Promise<void>((resolve, reject) => {
        const rzp = new window.Razorpay({
          key: payData.key_id,
          amount: payData.amount,
          currency: payData.currency,
          name: "DAILO",
          order_id: payData.razorpay_order_id,
          handler: async (response: any) => {
            try {
              await verifyPayment(orderNumber, response.razorpay_order_id, response.razorpay_payment_id, response.razorpay_signature);
              setResult({ order_number: orderNumber, total_amount: totalAmount, paid: true });
              sessionStorage.removeItem(IDEMPOTENCY_STORAGE_KEY);
              resolve();
            } catch (err: any) {
              setError(err?.message || "Payment verification failed");
              reject(err);
            }
          },
          modal: {
            ondismiss: () => {
              setError("Payment cancelled");
              reject(new Error("dismissed"));
            },
          },
        });
        rzp.on("payment.failed", (resp: any) => {
          setError(resp?.error?.description || "Payment failed");
          reject(new Error("failed"));
        });
        rzp.open();
      });
    } catch (err: any) {
      if (err?.message !== "dismissed" && err?.message !== "failed") {
        setError(err?.message || "Checkout failed");
      }
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="section">
      <div className="container">
        <h1>Checkout</h1>
        <p>Prepaid orders only.</p>
        <div className="card" style={{ marginBottom: 24 }}>
          <h3>Order summary</h3>
          <p>Adhesive Strength Mesh Double-Sided Tape Pack of 2 × {qty}</p>
          <p className="price">{formatPrice(pricing.sellingPrice * qty)}</p>
        </div>
        {result ? (
          <div className="card">
            <h3>{result.paid ? "Payment successful" : "Order created"}</h3>
            <p>Order number: {result.order_number}</p>
            <p>Total: {formatPrice(result.total_amount)}</p>
            <p>Payment status: {result.paid ? "paid" : "pending"}</p>
          </div>
        ) : (
          <form className="checkout-form" onSubmit={submit}>
            <input placeholder="Full name" value={form.customer_name} onChange={(e) => update("customer_name", e.target.value)} required />
            <input placeholder="Mobile number" value={form.customer_phone} onChange={(e) => update("customer_phone", e.target.value)} required />
            <input placeholder="Email address" type="email" value={form.customer_email} onChange={(e) => update("customer_email", e.target.value)} required />
            <input placeholder="House/flat/building" value={form.house_building} onChange={(e) => update("house_building", e.target.value)} required />
            <input placeholder="Street/area/locality" value={form.street_locality} onChange={(e) => update("street_locality", e.target.value)} required />
            <input placeholder="Landmark (optional)" value={form.landmark} onChange={(e) => update("landmark", e.target.value)} />
            <input placeholder="City" value={form.city} onChange={(e) => update("city", e.target.value)} required />
            <input placeholder="State" value={form.state} onChange={(e) => update("state", e.target.value)} required />
            <input placeholder="PIN code" value={form.pincode} onChange={(e) => update("pincode", e.target.value)} required />
            <input type="number" min={1} max={10} value={qty} onChange={(e) => setQty(Math.max(1, Number(e.target.value)))} />
            <p style={{ fontSize: 13, color: "#6b7280", marginTop: 8 }}>
              By placing this order, you agree to our{" "}
              <Link to="/terms" style={{ color: "var(--navy)", textDecoration: "underline" }}>Terms &amp; Conditions</Link>{" "}
              and{" "}
              <Link to="/privacy" style={{ color: "var(--navy)", textDecoration: "underline" }}>Privacy Policy</Link>
              .
            </p>
            <button type="submit" className="btn" disabled={loading}>{loading ? "Processing..." : "Pay Now"}</button>
            {error && <p style={{ color: "crimson" }}>{error}</p>}
          </form>
        )}
      </div>
    </section>
  );
}
