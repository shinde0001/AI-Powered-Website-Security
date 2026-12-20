import ResultCard from './ResultCard';
import AttackPaths from './AttackPaths';
import { generatePDFReport } from '../utils/pdfGenerator';

export default function ResultsList({ results, onSolve }) {
  if (!results) return null;

  const failedScannerNames = new Set(results.findings.map(f => f.scanner_name));
  const passedScanners = results.scanners_completed.filter(s => !failedScannerNames.has(s));
  const failedScanners = results.scanners_completed.filter(s => failedScannerNames.has(s));

  const uncheckedScanners = results.scanners_failed || [];

  const vulnerabilities = results.findings.filter(f => ['critical', 'high'].includes(f.severity.toLowerCase()));
  const hardening = results.findings.filter(f => ['medium', 'low'].includes(f.severity.toLowerCase()));
  const information = results.findings.filter(f => f.severity.toLowerCase() === 'info');

  return (
    <div className="results-container animate-slide-up">
      <div className="results-header">
        <div className="score-section">
          <h2>Security Score</h2>
          <div className={`score-value score-${getScoreClass(results.security_score)}`}>
            {results.security_score}
            <span className="score-max">/100</span>
          </div>
          
          {uncheckedScanners.length > 0 && (
            <p className="score-incomplete">
              ⚠️ {uncheckedScanners.length} checks could not run, so the real score may be lower.
            </p>
          )}

          {results.score_breakdown && (
            <div className="score-breakdown">
              <details>
                <summary>Score Calculation</summary>
                <div className="breakdown-content">
                  {results.score_breakdown.map((item) => (
                    <div className="breakdown-row" key={item.label}>
                      <span>{item.label}</span>
                      <span className="breakdown-points">
                        {item.count > 0 ? `${item.count} × ${item.penalty_per_item} = ${item.total_penalty}` : item.total_penalty}
                      </span>
                    </div>
                  ))}
                  <div className="breakdown-row total-row">
                    <span>Final</span>
                    <span>{results.security_score}</span>
                  </div>
                </div>
              </details>
            </div>
          )}

          <button 
            className="download-pdf-btn" 
            onClick={() => generatePDFReport(results)}
            title="Download PDF Report"
          >
            📄 Download Report
          </button>
        </div>
        <div className="scan-stats">
          <div className="stat-item">
            <span className="stat-label">Target</span>
            <span className="stat-value">{results.target_url}</span>
          </div>
          <div className="stat-item">
            <span className="stat-label">Unique Scanners</span>
            <span className="stat-value">{results.scanners_completed.length} completed</span>
          </div>
          <div className="stat-item">
            <span className="stat-label">Issues Found</span>
            <span className="stat-value stat-issues">{results.total_findings}</span>
          </div>
        </div>
      </div>

      <AttackPaths results={results} />

      <div className="scan-summary-section glass">
        <h3>Scanner Execution Summary</h3>
        <div className="summary-lists">
          <div className="summary-list passed">
            <h4>✅ Passed ({passedScanners.length})</h4>
            <p className="summary-text" style={{ color: '#4caf50' }}>🟢 PASS — No issue detected by automated testing</p>
            <ul>
              {passedScanners.map(s => <li key={s}>{s}</li>)}
            </ul>
          </div>
          <div className="summary-list failed">
            <h4>❌ Detected ({failedScanners.length})</h4>
            <p className="summary-text" style={{ color: '#f44336' }}>These scanners detected findings (including Info):</p>
            <ul>
              {failedScanners.map(s => <li key={s}>{s}</li>)}
            </ul>
          </div>
          {uncheckedScanners.length > 0 && (
            <div className="summary-list unchecked">
              <h4>⚠️ Could not check ({uncheckedScanners.length})</h4>
              <p className="summary-text" style={{ color: '#ffb347' }}>These did not finish, so they are not a pass:</p>
              <ul>
                {uncheckedScanners.map(s => <li key={s}>{s}</li>)}
              </ul>
            </div>
          )}
        </div>
      </div>

      <div className="findings-section">
        {results.findings.length === 0 ? (
          <div className="no-findings glass">
            <span className="success-icon">🎉</span>
            <p>No issues detected by the checks that ran.</p>
          </div>
        ) : (
          <div className="findings-list">
            {vulnerabilities.length > 0 && (
              <div className="findings-category">
                <h3>🔴 Vulnerabilities</h3>
                {vulnerabilities.map((f, i) => <ResultCard key={`vuln-${i}`} finding={f} onSolve={onSolve} />)}
              </div>
            )}
            
            {hardening.length > 0 && (
              <div className="findings-category">
                <h3>🟡 Security Hardening</h3>
                {hardening.map((f, i) => <ResultCard key={`hard-${i}`} finding={f} onSolve={onSolve} />)}
              </div>
            )}
            
            {information.length > 0 && (
              <div className="findings-category">
                <h3>🔵 Information</h3>
                {information.map((f, i) => <ResultCard key={`info-${i}`} finding={f} onSolve={onSolve} />)}
              </div>
            )}
          </div>
        )}
      </div>
      
      <div className="scan-disclaimer" style={{ marginTop: '2rem', textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.9rem' }}>
        <p><strong>Important:</strong> This automated scan does not guarantee the absence of vulnerabilities. Results should be validated manually and with authorized penetration testing where appropriate.</p>
      </div>
    </div>
  );
}

function getScoreClass(score) {
  if (score >= 90) return 'good';
  if (score >= 70) return 'warning';
  return 'danger';
}
