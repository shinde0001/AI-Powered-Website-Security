import { useState, useEffect } from 'react';
import { getSolution } from '../services/api';

export default function SolutionModal({ finding, onClose }) {
  const [solution, setSolution] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    async function fetchSolution() {
      try {
        const data = await getSolution(finding);
        setSolution(data);
      } catch (err) {
        setError(err.message);
      } finally {
        setLoading(false);
      }
    }
    fetchSolution();
  }, [finding]);

  return (
    <div className="modal-overlay">
      <div className="modal-content glass animate-slide-up">
        <button className="modal-close" onClick={onClose}>×</button>
        
        <div className="modal-header">
          <h2>✨ AI Remediation Guide</h2>
          <p className="modal-subtitle">For: {finding.finding}</p>
        </div>

        <div className="modal-body">
          {loading ? (
            <div className="modal-loading">
              <span className="scan-spinner"></span>
              <p>Analyzing vulnerability and generating solution...</p>
            </div>
          ) : error ? (
            <div className="error-message">
              <span className="error-icon">⚠️</span>
              {error}
            </div>
          ) : (
            solution && (
              <div className="solution-content">
                <section>
                  <h3>What is this?</h3>
                  <p>{solution.explanation}</p>
                </section>
                
                <section>
                  <h3>Why is it dangerous?</h3>
                  <p>{solution.why_dangerous}</p>
                  <p className="impact-text"><strong>Impact:</strong> {solution.impact}</p>
                </section>
                
                <section>
                  <h3>How to fix it</h3>
                  <ul className="fix-steps">
                    {solution.fix_steps.map((step, i) => (
                      <li key={i}>{step}</li>
                    ))}
                  </ul>
                </section>
                
                <section>
                  <h3>Best Practices</h3>
                  <ul className="best-practices">
                    {solution.best_practices.map((bp, i) => (
                      <li key={i}>{bp}</li>
                    ))}
                  </ul>
                </section>

                <div className="ai-disclaimer">
                  <strong>⚠️ AI-Generated Recommendation</strong>
                  <p>{solution.disclaimer}</p>
                </div>
              </div>
            )
          )}
        </div>
      </div>
    </div>
  );
}
