/**
 * API client — all backend communication goes through here.
 */

const API_BASE = 'http://localhost:8000/api';

/**
 * Start a new security scan.
 */
export async function startScan(url, scanScope = 'standard') {
  const res = await fetch(`${API_BASE}/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url, scan_scope: scanScope }),
  });

  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: 'Unknown error' }));
    throw new Error(err.detail || err.error || `Scan failed (${res.status})`);
  }

  return res.json();
}

/**
 * Get scan results by ID.
 */
export async function getScanResults(scanId) {
  const res = await fetch(`${API_BASE}/scan/${scanId}/results`);

  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: 'Unknown error' }));
    throw new Error(err.detail || err.error || `Failed to get results (${res.status})`);
  }

  return res.json();
}

/**
 * Get AI-generated solution for a finding.
 */
export async function getSolution(finding) {
  const res = await fetch(`${API_BASE}/solution`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      finding: finding.finding,
      severity: finding.severity,
      category: finding.category,
      location: finding.affected_url,
      description: finding.description,
      potential_impact: finding.potential_impact,
      recommended_fix: finding.recommended_fix,
      owasp_reference: finding.owasp_reference,
      cwe_id: finding.cwe_id,
      raw_data: finding.raw_data,
    }),
  });

  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: 'Unknown error' }));
    throw new Error(err.detail || err.error || `Solution failed (${res.status})`);
  }

  return res.json();
}

/**
 * Health check.
 */
export async function checkHealth() {
  const res = await fetch(`${API_BASE}/health`);
  return res.json();
}
