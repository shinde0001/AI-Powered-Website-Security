/**
 * Severity level color and label mapping.
 */

export const SEVERITY_CONFIG = {
  critical: { label: 'Critical', color: 'var(--severity-critical)', className: 'severity-critical' },
  high:     { label: 'High',     color: 'var(--severity-high)',     className: 'severity-high' },
  medium:   { label: 'Medium',   color: 'var(--severity-medium)',   className: 'severity-medium' },
  low:      { label: 'Low',      color: 'var(--severity-low)',      className: 'severity-low' },
  info:     { label: 'Info',     color: 'var(--severity-info)',     className: 'severity-info' },
};

/**
 * Get severity config by level string.
 */
export function getSeverity(level) {
  return SEVERITY_CONFIG[level] || SEVERITY_CONFIG.info;
}

/**
 * Sort order for severity (critical first).
 */
export const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
