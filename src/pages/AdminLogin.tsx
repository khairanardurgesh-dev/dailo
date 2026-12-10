import { useEffect, useState } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { supabase } from "../lib/supabase";

export default function AdminLogin() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const navigate = useNavigate();

  useEffect(() => {
    supabase?.auth.getSession().then(({ data }) => {
      const role = (data.session?.user.app_metadata as any)?.role;
      if (role === "admin") navigate("/admin", { replace: true });
    });
  }, [navigate]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!supabase) { setError("Supabase not configured"); return; }
    setLoading(true); setError("");
    const { data, error: err } = await supabase.auth.signInWithPassword({ email, password });
    setLoading(false);
    if (err) { setError(err.message); return; }
    const role = (data.user?.app_metadata as any)?.role;
    if (role !== "admin") {
      await supabase.auth.signOut();
      setError("Not authorized");
      return;
    }
    navigate("/admin", { replace: true });
  }

  return (
    <section className="section">
      <div className="container card" style={{ maxWidth: 420 }}>
        <h1>Admin Login</h1>
        <form onSubmit={handleSubmit} style={{ display: "grid", gap: 12 }}>
          <input type="email" placeholder="Email" value={email} onChange={(e) => setEmail(e.target.value)} required />
          <input type="password" placeholder="Password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          <button className="btn" disabled={loading}>{loading ? "Signing in..." : "Sign In"}</button>
          {error && <p style={{ color: "crimson" }}>{error}</p>}
        </form>
      </div>
    </section>
  );
}

export function RequireAdmin({ children }: { children: React.ReactNode }) {
  const [status, setStatus] = useState<"loading" | "ok" | "deny">("loading");
  useEffect(() => {
    if (!supabase) { setStatus("deny"); return; }
    supabase.auth.getSession().then(({ data }) => {
      const role = (data.session?.user.app_metadata as any)?.role;
      setStatus(role === "admin" ? "ok" : "deny");
    });
    const { data: sub } = supabase.auth.onAuthStateChange((_e, session) => {
      const role = (session?.user.app_metadata as any)?.role;
      setStatus(role === "admin" ? "ok" : "deny");
    });
    return () => sub.subscription.unsubscribe();
  }, []);
  if (status === "loading") return <section className="section"><div className="container">Loading...</div></section>;
  if (status === "deny") return <Navigate to="/admin/login" replace />;
  return <>{children}</>;
}
