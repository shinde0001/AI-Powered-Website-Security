/**
 * Scan scope selector — Quick / Standard / Deep.
 */

const SCOPES = [
  {
    id: 'quick',
    icon: '⚡',
    label: 'Quick Scan',
    desc: '5 scanners • ~30s',
    mode: 'passive',
  },
  {
    id: 'standard',
    icon: '🔍',
    label: 'Standard Scan',
    desc: '16 scanners • ~2 min',
    mode: 'active',
  },
  {
    id: 'deep',
    icon: '🛡️',
    label: 'Deep Scan',
    desc: '37 scanners • ~5 min',
    mode: 'active',
  },
];

export default function ScanScopeSelector({ scope, onScopeChange, disabled }) {
  return (
    <div className="scope-selector">
      {SCOPES.map((s) => (
        <button
          key={s.id}
          id={`scope-${s.id}`}
          type="button"
          className={`scope-pill ${scope === s.id ? 'scope-active' : ''}`}
          onClick={() => onScopeChange(s.id)}
          disabled={disabled}
        >
          <span className="scope-icon">{s.icon}</span>
          <span className="scope-label">{s.label}</span>
          <span className="scope-desc">{s.desc}</span>
          <span
            className={`scope-mode scope-mode-${s.mode}`}
            title={s.mode === 'passive'
              ? 'Only reads public headers, cookies and TLS. Safe for any site.'
              : 'Sends test payloads and probes ports/paths. Requires proof that you own the site.'}
          >
            {s.mode === 'passive' ? 'Passive · any site' : '🔒 Active · owner only'}
          </span>
        </button>
      ))}
    </div>
  );
}
