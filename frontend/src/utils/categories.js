/**
 * OWASP Top 10 (2021) category mapping.
 */

export const OWASP_CATEGORIES = {
  'A01': { id: 'A01', name: 'Broken Access Control', color: '#ef4444' },
  'A02': { id: 'A02', name: 'Cryptographic Failures', color: '#f97316' },
  'A03': { id: 'A03', name: 'Injection', color: '#ef4444' },
  'A04': { id: 'A04', name: 'Insecure Design', color: '#eab308' },
  'A05': { id: 'A05', name: 'Security Misconfiguration', color: '#f97316' },
  'A06': { id: 'A06', name: 'Vulnerable Components', color: '#eab308' },
  'A07': { id: 'A07', name: 'Auth Failures', color: '#ef4444' },
  'A08': { id: 'A08', name: 'Software & Data Integrity', color: '#f97316' },
  'A09': { id: 'A09', name: 'Logging & Monitoring', color: '#eab308' },
  'A10': { id: 'A10', name: 'SSRF', color: '#ef4444' },
};

/**
 * Extract OWASP category ID from reference string like "A05:2021 - Security Misconfiguration".
 */
export function getOwaspCategory(reference) {
  if (!reference) return null;
  const match = reference.match(/^(A\d{2})/);
  return match ? OWASP_CATEGORIES[match[1]] : null;
}
