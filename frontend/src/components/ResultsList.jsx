import ResultCard from './ResultCard';
import OSINTGraph from './OSINTGraph';
import { generatePDFReport } from '../utils/pdfGenerator';

export default function ResultsList({ results, onSolve }) {
  if (!results) return null;

  return (
    <div className="results-container animate-slide-up">
      <div className="results-header">
        <div className="score-section">
          <h2>Security Score</h2>
          <div className={`score-value score-${getScoreClass(results.security_score)}`}>
            {results.security_score}
            <span className="score-max">/100</span>
          </div>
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
            <span className="stat-label">Scanners</span>
            <span className="stat-value">{results.scanners_completed.length} completed</span>
          </div>
          <div className="stat-item">
            <span className="stat-label">Issues Found</span>
            <span className="stat-value stat-issues">{results.total_findings}</span>
          </div>
        </div>
      </div>

      {results.scan_scope.includes('OSINT') && (
        <OSINTGraph results={results} />
      )}

      <div className="findings-section">
        <h3>Detected Vulnerabilities</h3>
        {results.findings.length === 0 ? (
          <div className="no-findings glass">
            <span className="success-icon">🎉</span>
            <p>No vulnerabilities detected by the selected scanners!</p>
          </div>
        ) : (
          <div className="findings-list">
            {results.findings.map((f, i) => (
              <ResultCard key={i} finding={f} onSolve={onSolve} />
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function getScoreClass(score) {
  if (score >= 90) return 'good';
  if (score >= 70) return 'warning';
  return 'danger';
}
