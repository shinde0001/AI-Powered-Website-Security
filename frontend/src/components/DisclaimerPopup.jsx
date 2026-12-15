import { useState } from 'react';

/**
 * Legal disclaimer popup — blocks dashboard until user accepts.
 * Acceptance stored in localStorage.
 */
export default function DisclaimerPopup({ onAccept }) {
  const [checked, setChecked] = useState(false);

  return (
    <div className="disclaimer-overlay">
      <div className="disclaimer-modal glass animate-slide-up">
        <div className="disclaimer-icon">⚠️</div>
        <h2 className="disclaimer-title">Enterprise Security Authorization</h2>

        <div className="disclaimer-content">
          <p>Prior to utilizing the scanning engine, please verify compliance with our usage protocols:</p>

          <div className="disclaimer-terms">
            <div className="disclaimer-term">
              <span className="term-number">1</span>
              <p>
                <strong>Authorized Assessments Only:</strong>{' '}
                Only scan sites you own or have explicit permission to test. Standard and Deep scans require proof of ownership.
              </p>
            </div>

            <div className="disclaimer-term">
              <span className="term-number">2</span>
              <p>
                <strong>Low-Impact Testing:</strong>{' '}
                Quick scans are passive. Standard and Deep scans send safe, non-destructive test inputs and probe ports and paths, with request limits. They never submit forms that change data.
              </p>
            </div>

            <div className="disclaimer-term">
              <span className="term-number">3</span>
              <p>
                <strong>Minimal Data:</strong>{' '}
                Full scan results stay in memory and expire after one hour. Only a short summary of each website scan (score and issue titles) is saved locally for scan history. OSINT scans are never saved.
              </p>
            </div>

            <div className="disclaimer-term">
              <span className="term-number">4</span>
              <p>
                <strong>Actionable Intelligence:</strong>{' '}
                Findings are mapped to current OWASP Top 10 standards. AI-synthesized remediation guidance should be validated prior to production deployment.
              </p>
            </div>
          </div>
        </div>

        <label className="disclaimer-checkbox">
          <input
            type="checkbox"
            checked={checked}
            onChange={(e) => setChecked(e.target.checked)}
            id="disclaimer-agree"
          />
          <span>I have read, understood, and agree to the terms above.</span>
        </label>

        <button
          className="btn btn-primary disclaimer-btn"
          disabled={!checked}
          onClick={onAccept}
          id="disclaimer-accept-btn"
        >
          I Agree & Continue
        </button>
      </div>
    </div>
  );
}
