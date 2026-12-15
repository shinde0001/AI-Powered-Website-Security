/**
 * API client — all backend communication goes through here.
 */

const API_BASE = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000/api';

/**
 * Random id for this browser. Ownership verification is tied to it, so a
 * verified site unlocks active scans only for the person who verified it.
 */
function clientId() {
  let id = localStorage.getItem('client_id');
  if (!id) {
    id = crypto.randomUUID();
    localStorage.setItem('client_id', id);
  }
  return id;
}

const jsonHeaders = () => ({ 'Content-Type': 'application/json', 'X-Client-Id': clientId() });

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
    headers: jsonHeaders(),
    body: JSON.stringify({ url, scan_scope: scanScope }),
  });

  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: 'Unknown error' }));
    const error = new Error(err.detail || err.error || `Scan failed (${res.status})`);
    error.code = err.error;
    throw error;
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
    headers: jsonHeaders(),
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

async function postJSON(path, body) {
  const res = await fetch(`${API_BASE}${path}`, {
    method: 'POST',
    headers: jsonHeaders(),
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({ detail: 'Unknown error' }));
  if (!res.ok) throw new Error(data.detail || data.error || `Request failed (${res.status})`);
  return data;
}

/**
 * Ownership verification (unlocks active scans).
 */
export const getVerifyToken = (url) => postJSON('/verify/token', { url });
export const checkVerification = (url) => postJSON('/verify/check', { url });

/**
 * Attack-path analysis for a completed scan (chains of findings).
 */
export async function getAttackPaths(scanId) {
  const res = await fetch(`${API_BASE}/scan/${scanId}/attack-paths`, {
    headers: { 'X-Client-Id': clientId() },
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: 'Unknown error' }));
    throw new Error(err.detail || err.error || `Failed to load attack paths (${res.status})`);
  }
  return res.json();
}
