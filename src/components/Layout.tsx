import React from "react";
import { Link } from "react-router-dom";

export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <div className="site">
      <Header />
      <main className="main">{children}</main>
      <Footer />
    </div>
  );
}

function Header() {
  return (
    <header className="header">
      <div className="container header-inner">
        <Link to="/" className="brand">DAILO</Link>
        <nav className="nav">
          <Link to="/">Home</Link>
          <Link to="/product">Product</Link>
          <Link to="/about">About Us</Link>
          <Link to="/contact">Contact Us</Link>
        </nav>
      </div>
    </header>
  );
}

function Footer() {
  return (
    <footer className="footer">
      <div className="container footer-inner">
        <div>
          <strong>DAILO</strong>
          <p>Everyday essentials and practical products for Indian households.</p>
          <p>Make everyday better.</p>
        </div>
        <nav className="footer-nav">
          <Link to="/shipping">Shipping Policy</Link>
          <Link to="/refund">Refund &amp; Return Policy</Link>
          <Link to="/privacy">Privacy Policy</Link>
          <Link to="/terms">Terms &amp; Conditions</Link>
        </nav>
      </div>
      <div className="container footer-bottom">
        <small>© DAILO. All rights reserved.</small>
      </div>
    </footer>
  );
}
