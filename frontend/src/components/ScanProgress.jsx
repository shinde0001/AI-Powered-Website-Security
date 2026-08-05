import { useState, useEffect } from 'react';

export default function ScanProgress({ scanId, targetUrl, scope, onComplete }) {
  const [status, setStatus] = useState('scanning');
  const [elapsed, setElapsed] = useState(0);

  useEffect(() => {
    let timer = setInterval(() => setElapsed(e => e + 1), 1000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    let poller = setInterval(async () => {
      try {
        const res = await fetch(`http://localhost:8000/api/scan/${scanId}/results`);
        if (res.ok) {
          const data = await res.json();
          if (data.status === 'completed' || data.status === 'failed') {
            setStatus(data.status);
            clearInterval(poller);
            onComplete(data);
          }
        }
      } catch (err) {
        // Just keep polling
      }
    }, 2000); // poll every 2 seconds

    return () => clearInterval(poller);
  }, [scanId, onComplete]);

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
        <p className="scan-status-text">Analyzing headers, configurations, and vulnerabilities...</p>
      </div>
    </div>
  );
}
