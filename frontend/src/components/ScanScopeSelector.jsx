/**
 * Scan scope selector — Quick / Standard / Deep.
 */

const SCOPES = [
  {
    id: 'quick',
    icon: '⚡',
    label: 'Quick Scan',
    desc: '5 scanners • ~30s',
  },
  {
    id: 'standard',
    icon: '🔍',
    label: 'Standard Scan',
    desc: '16 scanners • ~2 min',
  },
  {
    id: 'deep',
    icon: '🛡️',
    label: 'Deep Scan',
    desc: '37 scanners • ~5 min',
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
        </button>
      ))}
    </div>
  );
}
