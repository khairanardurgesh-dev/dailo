import { useEffect, useState } from "react";
import { supabase } from "../lib/supabase";
import type { Order, FulfilmentStatus } from "../types/order";

export default function AdminDashboard() {
  const [orders, setOrders] = useState<Order[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  async function load() {
    if (!supabase) { setError("Supabase not configured"); setLoading(false); return; }
    setLoading(true); setError("");
    const { data, error: err } = await supabase
      .from("orders")
      .select("*")
      .order("created_at", { ascending: false });
    setLoading(false);
    if (err) { setError(err.message); return; }
    setOrders((data as Order[]) || []);
  }

  useEffect(() => { load(); }, []);

  async function updateStatus(id: string, status: FulfilmentStatus) {
    if (!supabase) return;
    const { error: err } = await supabase.from("orders").update({ fulfilment_status: status }).eq("id", id);
    if (err) { setError(err.message); return; }
    setOrders((prev) => prev.map((o) => (o.id === id ? { ...o, fulfilment_status: status } : o)));
  }

  async function logout() {
    await supabase?.auth.signOut();
    window.location.href = "/admin/login";
  }

  function copyDetails(o: Order) {
    const text = [
      `Order: ${o.order_number}`,
      `Name: ${o.customer_name}`,
      `Phone: ${o.customer_phone}`,
      `Email: ${o.customer_email}`,
      `Address: ${o.house_building}, ${o.street_locality}, ${o.landmark ?? ""}, ${o.city}, ${o.state} - ${o.pincode}`,
      `Product: ${o.product_name}`,
      `Qty: ${o.quantity}`,
      `Total: ₹${o.total_amount}`,
      `Payment: ${o.payment_status}`,
      `Fulfilment: ${o.fulfilment_status}`,
    ].join("\n");
    navigator.clipboard.writeText(text);
  }

  if (loading) return <section className="section"><div className="container">Loading orders...</div></section>;
  if (error) return <section className="section"><div className="container" style={{ color: "crimson" }}>{error}</div></section>;

  return (
    <section className="section">
      <div className="container">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <h1>Admin Dashboard</h1>
          <button className="btn" onClick={logout}>Logout</button>
        </div>
        {orders.length === 0 && <p>No orders yet.</p>}
        {orders.map((o) => (
          <div key={o.id} className="card" style={{ marginBottom: 16 }}>
            <p><strong>{o.order_number}</strong> — {new Date(o.created_at).toLocaleString()}</p>
            <p>{o.customer_name} | {o.customer_phone} | {o.customer_email}</p>
            <p>{o.house_building}, {o.street_locality}, {o.landmark ?? ""}, {o.city}, {o.state} - {o.pincode}</p>
            <p>{o.product_name} × {o.quantity} — ₹{o.total_amount} — Payment: {o.payment_status}</p>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <button className="btn" onClick={() => copyDetails(o)}>Copy Details</button>
              {(["awaiting_bhunel_order","ordered_from_bhunel","shipped","delivered"] as FulfilmentStatus[]).map((s) => (
                <button key={s} className="btn" onClick={() => updateStatus(o.id, s)} disabled={o.fulfilment_status === s}>
                  {s}
                </button>
              ))}
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}
