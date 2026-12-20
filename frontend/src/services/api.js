/**
 * API client — all backend communication goes through here.
 */

const API_BASE = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000/api';

const JSON_HEADERS = { 'Content-Type': 'application/json' };

/**
 * Start a new security scan.
 */
export async function startScan(url, scanScope = 'standard') {
  let endpoint = '/scan';
  if (url.includes('@') && !url.toLowerCase().startsWith('http')) {
    endpoint = '/scan/email';
  } else if (url.startsWith('+')) {
    endpoint = '/scan/phone';
  }

  const res = await fetch(`${API_BASE}${endpoint}`, {
    method: 'POST',
    headers: JSON_HEADERS,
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
    headers: JSON_HEADERS,
    body: JSON.stringify(finding),
  });

  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: 'Unknown error' }));
    throw new Error(err.detail || err.error || `Solution failed (${res.status})`);
  }

  return res.json();
}

/**
 * Score history for a website (oldest first).
 */
export async function getHistory(url, scope) {
  const params = new URLSearchParams({ url });
  if (scope) params.set('scope', scope);
  const res = await fetch(`${API_BASE}/history?${params}`);
  if (!res.ok) return [];
  return res.json();
}

/**
 * Attack-path analysis for a completed scan (chains of findings).
 */
export async function getAttackPaths(scanId) {
  const res = await fetch(`${API_BASE}/scan/${scanId}/attack-paths`);
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: 'Unknown error' }));
    throw new Error(err.detail || err.error || `Failed to load attack paths (${res.status})`);
  }
  return res.json();
}
