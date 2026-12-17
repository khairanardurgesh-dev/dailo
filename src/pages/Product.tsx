import { useState } from "react";
import { Link } from "react-router-dom";
import { pricing, formatPrice } from "../config/pricing";

export default function Product() {
  const [qty, setQty] = useState(1);
  const images = ["/images/1.jpg", "/images/2.jpg", "/images/3.jpg"];
  return (
    <>
      <section className="section">
        <div className="container hero-grid">
          <div>
            <img src={images[0]} alt="Product main" className="product-img" />
            <div className="gallery" style={{ marginTop: 16 }}>
              {images.map((src, i) => (
                <img key={i} src={src} alt={`Product ${i + 1}`} />
              ))}
            </div>
          </div>
          <div>
            <span className="launch-label">{pricing.launchLabel}</span>
            <h1>Adhesive Strength Mesh Double-Sided Tape Pack of 2</h1>
            <p className="price">{formatPrice(pricing.sellingPrice)}</p>
            <p>Mesh-structured double-sided adhesive tape for lightweight household, office, craft and DIY applications.</p>
            <div style={{ margin: "16px 0" }}>
              <label>Quantity </label>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <button
                  type="button"
                  disabled={qty <= 1}
                  onClick={() => setQty(qty - 1)}
                  style={{ width: 36, padding: 4 }}
                >
                  −
                </button>
                <input
                  type="number"
                  min={1}
                  max={10}
                  value={qty}
                  onChange={(e) => {
                    const v = e.target.value;
                    if (v === "") return;
                    const n = Number(v);
                    if (!isNaN(n)) setQty(Math.max(1, Math.min(10, n)));
                  }}
                  onBlur={() => {
                    setQty(Math.max(1, Math.min(10, Number(qty || 1))));
                  }}
                  style={{ width: 60, padding: 8 }}
                />
                <button
                  type="button"
                  disabled={qty >= 10}
                  onClick={() => setQty(qty + 1)}
                  style={{ width: 36, padding: 4 }}
                >
                  +
                </button>
              </div>
            </div>
            <Link to={`/checkout?qty=${qty}`} className="btn">Buy Now</Link>
          </div>
        </div>
      </section>

      <section className="section">
        <div className="container grid-2">
          <div className="card">
            <h3>Product description</h3>
            <p>Double-sided adhesive tape with a mesh structure, suitable for lightweight household, office, craft and DIY tasks.</p>
          </div>
          <div className="card">
            <h3>Practical uses</h3>
            <ul>
              <li>Securing lightweight items</li>
              <li>Craft and DIY projects</li>
              <li>Office and home organization</li>
            </ul>
          </div>
        </div>
      </section>

      <section className="section">
        <div className="container card">
          <h3>How to use</h3>
          <ol>
            <li>Apply to a clean, dry and smooth surface.</li>
            <li>Press firmly after application.</li>
            <li>Adhesion can vary depending on the surface and the weight of the item.</li>
          </ol>
        </div>
      </section>

      <section className="section">
        <div className="container card">
          <h3>Important information &amp; limitations</h3>
          <p>Adhesion varies by surface and item weight. Not intended for heavy-duty or safety-critical applications. Test on a small area first where appropriate.</p>
        </div>
      </section>

      <section className="section">
        <div className="container faq">
          <h3>Frequently asked questions</h3>
          <details><summary>Is it waterproof?</summary><p>No performance guarantees are made; use on clean, dry surfaces.</p></details>
          <details><summary>What surfaces work best?</summary><p>Clean, dry, smooth surfaces.</p></details>
          <details><summary>Can it hold heavy items?</summary><p>Intended for lightweight applications only.</p></details>
        </div>
      </section>
    </>
  );
}
