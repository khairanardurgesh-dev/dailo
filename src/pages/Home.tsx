import { Link } from "react-router-dom";
import { pricing, formatPrice } from "../config/pricing";

export default function Home() {
  return (
    <>
      <section className="hero">
        <div className="container hero-grid">
          <div>
            <span className="launch-label">{pricing.launchLabel}</span>
            <h1>Adhesive Strength Mesh Double-Sided Tape Pack of 2</h1>
            <p className="price">{formatPrice(pricing.sellingPrice)}</p>
            <p>Premium mesh-structured double-sided adhesive tape for lightweight household, office, craft and DIY use.</p>
            <Link to="/product" className="btn">View Product</Link>
          </div>
          <img src="/images/1.jpg" alt="Product" className="product-img" />
        </div>
      </section>
      <section className="section">
        <div className="container">
          <h2>Practical everyday essentials</h2>
          <p>DAILO brings simple, reliable products for Indian households.</p>
        </div>
      </section>
    </>
  );
}
