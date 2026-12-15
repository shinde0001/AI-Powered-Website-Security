import { useEffect, useState } from 'react';
import { getHistory } from '../services/api';

const W = 1000;
const H = 200;
const PAD = { top: 16, right: 20, bottom: 28, left: 36 };

function formatDate(iso) {
  return new Date(iso).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

function formatDateTime(iso) {
  return new Date(iso).toLocaleString(undefined, {
    month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
  });
}

function ScoreChart({ points }) {
  const [hover, setHover] = useState(null);
  const innerW = W - PAD.left - PAD.right;
  const innerH = H - PAD.top - PAD.bottom;
  const x = (i) => PAD.left + (points.length === 1 ? innerW / 2 : (i / (points.length - 1)) * innerW);
  const y = (score) => PAD.top + innerH - (score / 100) * innerH;
  const path = points.map((p, i) => `${i ? 'L' : 'M'}${x(i)},${y(p.score)}`).join(' ');
  const labelEvery = Math.max(1, Math.ceil(points.length / 6));
  const sameDay = new Set(points.map((p) => new Date(p.started_at).toDateString())).size === 1;
  const tickLabel = (iso) => (sameDay
    ? new Date(iso).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
    : formatDate(iso));

  return (
    <div className="history-chart">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Security score over time">
        {[0, 50, 100].map((v) => (
          <g key={v}>
            <line className="history-grid" x1={PAD.left} x2={W - PAD.right} y1={y(v)} y2={y(v)} />
            <text className="history-axis" x={PAD.left - 8} y={y(v) + 4} textAnchor="end">{v}</text>
          </g>
        ))}
        {points.map((p, i) => (i % labelEvery === 0 || i === points.length - 1) && (
          <text key={p.scan_id} className="history-axis" x={x(i)} y={H - 8} textAnchor="middle">
            {tickLabel(p.started_at)}
          </text>
        ))}
        {hover !== null && (
          <line className="history-crosshair" x1={x(hover)} x2={x(hover)} y1={PAD.top} y2={PAD.top + innerH} />
        )}
        <path className="history-line" d={path} />
        {points.map((p, i) => (
          <g key={p.scan_id}>
            <circle className="history-dot" cx={x(i)} cy={y(p.score)} r={hover === i ? 6 : 4} />
            <rect
              className="history-hit"
              x={x(i) - innerW / Math.max(points.length - 1, 1) / 2}
              y={PAD.top}
              width={innerW / Math.max(points.length - 1, 1)}
              height={innerH}
              onMouseEnter={() => setHover(i)}
              onMouseLeave={() => setHover(null)}
            />
          </g>
        ))}
        {points.length > 0 && hover !== points.length - 1 && (
          <text className="history-endlabel" x={x(points.length - 1)} y={y(points.at(-1).score) - 10} textAnchor="middle">
            {points.at(-1).score}
          </text>
        )}
      </svg>
      {hover !== null && (
        <div
          className="history-tooltip"
          style={{ left: `${(x(hover) / W) * 100}%`, top: `${(y(points[hover].score) / H) * 100}%` }}
        >
          <strong>{points[hover].score}/100</strong>
          <span>{points[hover].total} issues</span>
          <span>{formatDateTime(points[hover].started_at)}</span>
        </div>
      )}
    </div>
  );
}

function IssueList({ title, items, kind }) {
  if (!items.length) return null;
  return (
    <div className={`history-issues history-issues-${kind}`}>
      <h4>{kind === 'new' ? '▲' : '✓'} {title}</h4>
      <ul>
        {items.map((f) => (
          <li key={`${f.scanner_name}-${f.finding}`}>
            <span className={`history-sev sev-${f.severity}`}>{f.severity}</span>
            {f.finding}
          </li>
        ))}
      </ul>
    </div>
  );
}

export default function ScanHistory({ results }) {
  const [points, setPoints] = useState([]);
  const cmp = results.comparison;

  useEffect(() => {
    let cancelled = false;
    getHistory(results.target_url, results.scan_scope)
      .then((data) => { if (!cancelled) setPoints(data); })
      .catch(() => {});
    return () => { cancelled = true; };
  }, [results.target_url, results.scan_scope, results.scan_id]);

  if (!cmp && points.length < 2) {
    return (
      <div className="history-container glass animate-fade-in">
        <p className="history-first">
          📌 First {results.scan_scope} scan of this site saved. Scan again later to see what changed.
        </p>
      </div>
    );
  }

  const change = cmp?.score_change ?? 0;
  const trend = change > 0 ? 'up' : change < 0 ? 'down' : 'flat';

  return (
    <div className="history-container glass animate-fade-in">
      <div className="history-header">
        <h3>Since last scan</h3>
        {cmp && <span className="history-since">{formatDateTime(cmp.previous_scan_at)}</span>}
      </div>

      {cmp && (
        <div className="history-summary">
          <div className={`history-stat trend-${trend}`}>
            <span className="history-stat-value">
              {change > 0 ? '▲ +' : change < 0 ? '▼ ' : ''}{change}
            </span>
            <span className="history-stat-label">score ({cmp.previous_score} → {results.security_score})</span>
          </div>
          <div className="history-stat">
            <span className="history-stat-value">{cmp.new_issues.length}</span>
            <span className="history-stat-label">new issues</span>
          </div>
          <div className="history-stat">
            <span className="history-stat-value">{cmp.fixed_issues.length}</span>
            <span className="history-stat-label">fixed</span>
          </div>
          <div className="history-stat">
            <span className="history-stat-value">{cmp.unchanged_count}</span>
            <span className="history-stat-label">unchanged</span>
          </div>
        </div>
      )}

      {cmp && (
        <div className="history-lists">
          <IssueList title="New issues" items={cmp.new_issues} kind="new" />
          <IssueList title="Fixed" items={cmp.fixed_issues} kind="fixed" />
        </div>
      )}

      {points.length >= 2 && (
        <>
          <h4 className="history-chart-title">Score over time</h4>
          <ScoreChart points={points} />
          <details className="history-table">
            <summary>Show as table</summary>
            <table>
              <thead><tr><th>Date</th><th>Score</th><th>Issues</th></tr></thead>
              <tbody>
                {points.map((p) => (
                  <tr key={p.scan_id}>
                    <td>{formatDateTime(p.started_at)}</td>
                    <td>{p.score}</td>
                    <td>{p.total}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </details>
        </>
      )}
    </div>
  );
}
