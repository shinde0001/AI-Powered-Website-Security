/**
 * App footer.
 */
export default function Footer() {
  return (
    <footer className="app-footer">
      <div className="container footer-inner">
        <p className="footer-text">
          Built for defensive security assessment only.
          <span className="footer-separator">•</span>
          Open Source
        </p>
        <p className="footer-disclaimer">
          AI-generated recommendations — verify before applying to production.
        </p>
      </div>
    </footer>
  );
}
