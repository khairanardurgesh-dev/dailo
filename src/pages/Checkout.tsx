import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Link } from "react-router-dom";
import { supabase } from "../lib/supabase";
import { pricing, formatPrice } from "../config/pricing";

const IDEMPOTENCY_STORAGE_KEY = "dailo_checkout_idempotency_key";

function newKey() {
  if (typeof crypto !== "undefined" && crypto.randomUUID) return crypto.randomUUID();
  return `key-${Date.now()}-${Math.random().toString(36).slice(2)}`;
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
  const [result, setResult] = useState<{ order_number: string; total_amount: number } | null>(null);

  useEffect(() => {
    if (!sessionStorage.getItem(IDEMPOTENCY_STORAGE_KEY)) {
      sessionStorage.setItem(IDEMPOTENCY_STORAGE_KEY, newKey());
    }
  }, []);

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

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (loading) return;
    const v = valid();
    if (v) { setError(v); return; }
    if (!supabase) { setError("Supabase not configured"); return; }
    setLoading(true); setError("");
    const key = sessionStorage.getItem(IDEMPOTENCY_STORAGE_KEY) || newKey();
    sessionStorage.setItem(IDEMPOTENCY_STORAGE_KEY, key);
    const { data, error: err } = await supabase.functions.invoke("create-order", {
      body: {
        customer_name: form.customer_name,
        customer_phone: form.customer_phone,
        customer_email: form.customer_email,
        house_building: form.house_building,
        street_locality: form.street_locality,
        landmark: form.landmark || null,
        city: form.city,
        state: form.state,
        pincode: form.pincode,
        quantity: qty,
      },
      headers: { "idempotency-key": key },
    });
    setLoading(false);
    if (err) { setError(err.message || "Failed to create order"); return; }
    setResult({ order_number: data.order_number, total_amount: data.total_amount });
    sessionStorage.removeItem(IDEMPOTENCY_STORAGE_KEY);
  }

  return (
    <section className="section">
      <div className="container">
        <h1>Checkout</h1>
        <p>Prepaid orders only. Payment processing not yet integrated.</p>
        <div className="card" style={{ marginBottom: 24 }}>
          <h3>Order summary</h3>
          <p>Adhesive Strength Mesh Double-Sided Tape Pack of 2 × {qty}</p>
          <p className="price">{formatPrice(pricing.sellingPrice * qty)}</p>
        </div>
        {result ? (
          <div className="card">
            <h3>Order created</h3>
            <p>Order number: {result.order_number}</p>
            <p>Total: {formatPrice(result.total_amount)}</p>
            <p>Payment status: pending</p>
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
            <button type="submit" className="btn" disabled={loading}>{loading ? "Submitting..." : "Place Order"}</button>
            {error && <p style={{ color: "crimson" }}>{error}</p>}
          </form>
        )}
      </div>
    </section>
  );
}
