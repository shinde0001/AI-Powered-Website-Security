/**
 * OSINTResults — one-page, clean view of all public data found for an email or phone.
 * Renders markdown (bold, lists, code, links), shows photos inline, groups by category.
 * No AI Solution button — the built-in findings already explain everything.
 */

import { useState } from 'react';
import DOMPurify from 'dompurify';
import SeverityBadge from './SeverityBadge';
import OSINTGraph from './OSINTGraph';
import { generatePDFReport } from '../utils/pdfGenerator';
import './OSINTResults.css';

/* ---- Simple markdown → HTML (no extra library) ---- */
function md(text) {
  if (!text) return '';
  let html = text
    // bold
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    // inline code
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    // links
    .replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>')
    // bare URLs (not already in href)
    .replace(/(^|[^"=])(https?:\/\/[^\s<)]+)/gm, '$1<a href="$2" target="_blank" rel="noopener noreferrer">$2</a>')
    // list items  "- text"
    .replace(/^- (.+)$/gm, '<li>$1</li>')
    // wrap consecutive <li> in <ul>
    .replace(/((?:<li>.*<\/li>\n?)+)/g, '<ul>$1</ul>')
    // line breaks (double newline = paragraph, single = <br>)
    .replace(/\n{2,}/g, '</p><p>')
    .replace(/\n/g, '<br/>');
  html = `<p>${html}</p>`;
  return DOMPurify.sanitize(html, { ADD_ATTR: ['target'] });
}

/* ---- Extract photo URLs from description text ---- */
function extractPhotos(desc) {
  const photoMatch = desc.match(/Avatar\/Photo:\*?\*?\s*(https?:\/\/[^\s<)]+)/i);
  return photoMatch ? [photoMatch[1]] : [];
}

/* ---- Category icons ---- */
const CAT_ICONS = {
  'Identity Exposure': '🪪',
  'Account Exposure': '👤',
  'Data Breaches': '💀',
  'Email Security': '📧',
  'Cryptographic Exposure': '🔑',
  'Ecosystem Exposure': '🌐',
  'Corporate Exposure': '🏢',
  'Information Gathering': '📱',
};

/* ---- Severity order for sorting ---- */
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };


export default function OSINTResults({ results }) {
  const [expandedCards, setExpandedCards] = useState(new Set());

  if (!results || !results.findings) return null;

  const target = results.target_url;
  const isPhone = target.startsWith('+');

  // Group findings by category, sorted by severity within each group
  const grouped = {};
  [...results.findings]
    .sort((a, b) => (SEV_ORDER[a.severity] ?? 5) - (SEV_ORDER[b.severity] ?? 5))
    .forEach(f => {
      const cat = f.category || 'Other';
      if (!grouped[cat]) grouped[cat] = [];
      grouped[cat].push(f);
    });

  // Sort categories: ones with critical/high findings first
  const catOrder = Object.entries(grouped).sort(([, a], [, b]) => {
    const worstA = Math.min(...a.map(f => SEV_ORDER[f.severity] ?? 5));
    const worstB = Math.min(...b.map(f => SEV_ORDER[f.severity] ?? 5));
    return worstA - worstB;
  });

  const toggleCard = (id) => {
    setExpandedCards(prev => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id); else next.add(id);
      return next;
    });
  };

  const expandAll = () => {
    const allIds = results.findings.map((_, i) => i);
    setExpandedCards(new Set(allIds));
  };
  const collapseAll = () => setExpandedCards(new Set());

  // Stats
  const totalFindings = results.findings.length;
  const criticalCount = results.findings.filter(f => f.severity === 'critical').length;
  const highCount = results.findings.filter(f => f.severity === 'high').length;

  return (
    <div className="osint-results animate-slide-up">
      {/* ---- Header ---- */}
      <div className="osint-header glass">
        <div className="osint-header-top">
          <div className="osint-target-info">
            <span className="osint-target-icon">{isPhone ? '📱' : '📧'}</span>
            <div>
              <h2 className="osint-target">{target}</h2>
              <span className="osint-label">{isPhone ? 'Phone OSINT' : 'Email OSINT'} Report</span>
            </div>
          </div>
          {results.security_score != null && (
            <div className="osint-score-box">
              <div className={`osint-score score-${results.security_score >= 70 ? 'good' : results.security_score >= 40 ? 'warning' : 'danger'}`}>
                {results.security_score}
              </div>
              <span className="osint-score-label">Privacy Score</span>
            </div>
          )}
        </div>

        <div className="osint-stats-row">
          <div className="osint-stat">
            <span className="osint-stat-num">{totalFindings}</span>
            <span className="osint-stat-label">Findings</span>
          </div>
          <div className="osint-stat">
            <span className="osint-stat-num osint-stat-critical">{criticalCount}</span>
            <span className="osint-stat-label">Critical</span>
          </div>
          <div className="osint-stat">
            <span className="osint-stat-num osint-stat-high">{highCount}</span>
            <span className="osint-stat-label">High</span>
          </div>
          <div className="osint-stat">
            <span className="osint-stat-num">{results.scanners_completed?.length || 0}</span>
            <span className="osint-stat-label">Sources</span>
          </div>
          {results.duration_seconds && (
            <div className="osint-stat">
              <span className="osint-stat-num">{Math.round(results.duration_seconds)}s</span>
              <span className="osint-stat-label">Time</span>
            </div>
          )}
        </div>

        <div className="osint-actions">
          <button className="btn btn-secondary" onClick={expandAll}>Expand All</button>
          <button className="btn btn-secondary" onClick={collapseAll}>Collapse All</button>
          <button className="btn btn-secondary" onClick={() => generatePDFReport(results)}>📄 Download PDF</button>
        </div>
      </div>

      {/* ---- Intelligence Graph ---- */}
      <OSINTGraph results={results} />

      {/* ---- All findings by category ---- */}
      <div className="osint-findings">
        {catOrder.map(([category, findings]) => (
          <div className="osint-category" key={category}>
            <h3 className="osint-cat-title">
              <span className="osint-cat-icon">{CAT_ICONS[category] || '🔍'}</span>
              {category}
              <span className="osint-cat-count">{findings.length}</span>
            </h3>

            {findings.map((f, idx) => {
              const globalIdx = results.findings.indexOf(f);
              const isExpanded = expandedCards.has(globalIdx);
              const photos = extractPhotos(f.description);

              return (
                <div
                  key={`${category}-${idx}`}
                  className={`osint-card severity-accent-${f.severity} ${isExpanded ? 'osint-card-expanded' : ''}`}
                  onClick={() => toggleCard(globalIdx)}
                >
                  {/* Card header — always visible */}
                  <div className="osint-card-header">
                    <div className="osint-card-title-row">
                      {photos.length > 0 && (
                        <img src={photos[0]} alt="Profile" className="osint-card-thumb" />
                      )}
                      <div>
                        <h4 className="osint-card-title">{f.finding}</h4>
                        <span className="osint-card-scanner">{f.scanner_name}</span>
                      </div>
                    </div>
                    <div className="osint-card-badges">
                      <SeverityBadge severity={f.severity} />
                      <span className={`osint-expand-icon ${isExpanded ? 'expanded' : ''}`}>▼</span>
                    </div>
                  </div>

                  {/* Expanded details */}
                  {isExpanded && (
                    <div className="osint-card-body" onClick={e => e.stopPropagation()}>
                      {/* Photos */}
                      {photos.length > 0 && (
                        <div className="osint-photos">
                          {photos.map((url, pi) => (
                            <a key={pi} href={url} target="_blank" rel="noopener noreferrer">
                              <img src={url} alt="Found photo" className="osint-photo" />
                            </a>
                          ))}
                        </div>
                      )}

                      {/* Description — rendered markdown */}
                      <div
                        className="osint-desc"
                        dangerouslySetInnerHTML={{ __html: md(f.description) }}
                      />

                      {/* Impact */}
                      {f.potential_impact && f.potential_impact !== 'None' && (
                        <div className="osint-impact">
                          <strong>⚠️ Impact:</strong> {f.potential_impact}
                        </div>
                      )}

                      {/* Fix — already in the finding, no AI needed */}
                      {f.recommended_fix && (
                        <div className="osint-fix">
                          <strong>🛡️ What to do:</strong>
                          <div dangerouslySetInnerHTML={{ __html: md(f.recommended_fix) }} />
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        ))}
      </div>

      {/* ---- Sources used ---- */}
      <div className="osint-sources glass">
        <h3>✅ Checked ({results.scanners_completed?.length || 0})</h3>
        <div className="osint-source-list">
          {results.scanners_completed?.map(s => (
            <span key={s} className="osint-source-tag">✅ {s}</span>
          ))}
        </div>
        {results.scanners_failed?.length > 0 && (
          <>
            <h3 className="osint-unchecked-title">⚠️ Could not check ({results.scanners_failed.length})</h3>
            <p className="osint-label-note">These sites blocked the request or did not answer. This does not mean &quot;not found&quot;.</p>
            <div className="osint-source-list">
              {results.scanners_failed.map(s => (
                <span key={s} className="osint-source-tag osint-source-failed">{s}</span>
              ))}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
