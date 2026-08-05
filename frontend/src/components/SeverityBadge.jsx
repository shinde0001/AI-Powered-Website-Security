import { SEVERITY_CONFIG } from '../utils/severity';

export default function SeverityBadge({ severity }) {
  const config = SEVERITY_CONFIG[severity] || SEVERITY_CONFIG.info;
  
  return (
    <span className={`severity-badge ${config.className}`}>
      {config.label}
    </span>
  );
}
