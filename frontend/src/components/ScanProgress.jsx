import { useState, useEffect, useRef } from 'react';
import { getScanResults } from '../services/api';

export default function ScanProgress({ scanId, targetUrl, scope, onComplete }) {
  const [status, setStatus] = useState('scanning');
  const [elapsed, setElapsed] = useState(0);

  useEffect(() => {
    let timer = setInterval(() => setElapsed(e => e + 1), 1000);
    return () => clearInterval(timer);
  }, []);

  const [error, setError] = useState(null);
  const errorCount = useRef(0);

  useEffect(() => {
    if (error) return;
    
    let poller = setInterval(async () => {
      try {
        const data = await getScanResults(scanId);
        errorCount.current = 0;
        if (data.status === 'completed' || data.status === 'failed') {
          setStatus(data.status);
          clearInterval(poller);
          onComplete(data);
        }
      } catch (err) {
        errorCount.current += 1;
        if (errorCount.current > 3) {
          clearInterval(poller);
          setError("Failed to fetch scan progress after multiple attempts.");
        }
      }
    }, 2000); // poll every 2 seconds

    return () => clearInterval(poller);
  }, [scanId, onComplete, error]);

  return (
    <div className="scan-progress-box glass">
      <div className="scan-progress-header">
        <h3>
          <span className="scan-spinner"></span>
          Scanning Target
        </h3>
        <span className="scan-timer">{elapsed}s</span>
      </div>
      <div className="scan-progress-details">
        <p><strong>Target:</strong> {targetUrl}</p>
        <p><strong>Scope:</strong> {scope}</p>
        {error ? (
          <p className="scan-status-text" style={{ color: 'red' }}>{error}</p>
        ) : (
          <p className="scan-status-text">Analyzing headers, configurations, and vulnerabilities...</p>
        )}
      </div>
    </div>
  );
}
