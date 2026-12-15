import { useState } from 'react';
import { getAttackPaths } from '../services/api';

export default function AttackPaths({ results }) {
  const [state, setState] = useState('idle'); // idle | loading | done | error
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);

  const realFindings = results.findings.filter(
    (f) => f.severity !== 'info' && !['Pass', 'Informational'].includes(f.status),
  ).length;

  const analyze = async () => {
    setState('loading');
    setError(null);
    try {
      setData(await getAttackPaths(results.scan_id));
      setState('done');
    } catch (err) {
      setError(err.message);
      setState('error');
    }
  };

  return (
    <div className="attack-paths glass">
      <div className="ap-header">
        <div>
          <h3>🧩 Attack Paths</h3>
          <p className="ap-subtitle">
            See how separate findings could be chained into a multi-step attack.
          </p>
        </div>
        {state !== 'done' && (
          <button
            className="ap-analyze-btn"
            onClick={analyze}
            disabled={state === 'loading' || realFindings < 2}
            title={realFindings < 2 ? 'Need at least two findings to chain' : ''}
          >
            {state === 'loading' ? 'Analyzing…' : 'Analyze attack paths'}
          </button>
        )}
      </div>

      {realFindings < 2 && state === 'idle' && (
        <p className="ap-empty">Not enough findings to build an attack path. Run a deeper scan.</p>
      )}

      {state === 'error' && <p className="ap-error">⚠️ {error}</p>}

      {state === 'done' && data && (
        <>
          <div className="ap-meta">
            <span>{data.summary}</span>
            <span className={`ap-badge ap-badge-${data.generated_by}`}>
              {data.generated_by === 'ai' ? '✨ AI analysis' : '⚙️ Rule-based'}
            </span>
          </div>

          {data.paths.length === 0 ? (
            <p className="ap-empty">No multi-step attack paths were found among these findings. That is a good sign.</p>
          ) : (
            <ol className="ap-list">
              {data.paths.map((path, i) => (
                <li key={i} className={`ap-path sev-border-${path.severity}`}>
                  <div className="ap-path-head">
                    <span className={`ap-sev sev-${path.severity}`}>{path.severity}</span>
                    <h4>{path.title}</h4>
                  </div>

                  <div className="ap-chain">
                    {path.steps.map((step, j) => (
                      <div key={j} className="ap-step">
                        <div className="ap-step-finding">{step.finding}</div>
                        <div className="ap-step-role">{step.role}</div>
                        {j < path.steps.length - 1 && <span className="ap-arrow">↓</span>}
                      </div>
                    ))}
                  </div>

                  <p className="ap-narrative">{path.narrative}</p>
                  <p className="ap-impact"><strong>Impact:</strong> {path.impact}</p>
                  {path.priority_fix && (
                    <p className="ap-fix">
                      <strong>Fix first:</strong> {path.priority_fix} — this breaks the chain.
                    </p>
                  )}
                </li>
              ))}
            </ol>
          )}

          <p className="ap-disclaimer">{data.disclaimer}</p>
        </>
      )}
    </div>
  );
}
