/**
 * App header with branding.
 */
export default function Header() {
  return (
    <header className="app-header">
      <div className="container header-inner">
        <div className="header-brand">
          <div className="header-logo">🛡️</div>
          <div>
            <h1 className="header-title">Parth.AI</h1>
            <p className="header-tagline">AI-Powered Website Security</p>
          </div>
        </div>
        <nav className="header-nav">
          <span className="header-status">
            <span className="status-dot"></span>
            System Online
          </span>
        </nav>
      </div>
    </header>
  );
}
