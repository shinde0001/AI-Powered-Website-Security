import SeverityBadge from './SeverityBadge';

export default function ResultCard({ finding, onSolve }) {
  return (
    <div className={`result-card severity-border-${finding.severity} glass`}>
      <div className="result-card-header">
        <h3 className="finding-title">{finding.finding}</h3>
        <SeverityBadge severity={finding.severity} />
      </div>
      
      <div className="finding-meta">
        <span className="finding-category">{finding.category}</span>
        {finding.cwe_id && <span className="finding-cwe">{finding.cwe_id}</span>}
        {finding.confidence && <span className="finding-confidence">Confidence: {finding.confidence}</span>}
        {finding.status && <span className={`finding-status status-${finding.status.toLowerCase().replace(/\s+/g, '-')}`}>{finding.status}</span>}
      </div>
      
      <p className="finding-desc">{finding.description}</p>
      
      {finding.evidence && (
        <div className="finding-evidence">
          <strong>Evidence:</strong>
          <pre>{finding.evidence}</pre>
        </div>
      )}
      
      <div className="result-card-footer">
        <button className="btn btn-secondary btn-solve" onClick={() => onSolve(finding)}>
          ✨ AI Solution
        </button>
      </div>
    </div>
  );
}
