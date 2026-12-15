import { useEffect, useRef, useState } from 'react';
import { checkVerification, getVerifyToken } from '../services/api';

function CopyField({ label, value }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard blocked: the value is still selectable */
    }
  };
  return (
    <div className="verify-field">
      <span className="verify-field-label">{label}</span>
      <div className="verify-field-row">
        <code>{value}</code>
        <button type="button" className="verify-copy" onClick={copy}>{copied ? 'Copied' : 'Copy'}</button>
      </div>
    </div>
  );
}

export default function VerifyPanel({ url, scope, onVerified, onCancel }) {
  const [info, setInfo] = useState(null);
  const [tab, setTab] = useState('file');
  const [checking, setChecking] = useState(false);
  const [message, setMessage] = useState(null);
  const [loadError, setLoadError] = useState(null);
  const onVerifiedRef = useRef(onVerified);
  onVerifiedRef.current = onVerified;

  useEffect(() => {
    let cancelled = false;
    getVerifyToken(url)
      .then((data) => {
        if (cancelled) return;
        if (data.verified) onVerifiedRef.current();
        else setInfo(data);
      })
      .catch((err) => { if (!cancelled) setLoadError(err.message); });
    return () => { cancelled = true; };
  }, [url]);

  const check = async () => {
    setChecking(true);
    setMessage(null);
    try {
      const result = await checkVerification(url);
      if (result.verified) {
        onVerified();
      } else {
        setMessage(tab === 'file'
          ? 'Token not found yet. Make sure the file is reachable at the exact URL above, without redirects.'
          : 'TXT record not found yet. DNS changes can take a few minutes (sometimes up to an hour) to appear.');
      }
    } catch (err) {
      setMessage(err.message);
    } finally {
      setChecking(false);
    }
  };

  if (loadError) {
    return (
      <div className="verify-panel glass animate-fade-in">
        <p className="verify-error">⚠️ {loadError}</p>
        <button type="button" className="verify-secondary" onClick={onCancel}>Close</button>
      </div>
    );
  }

  if (!info) return null;

  return (
    <div className="verify-panel glass animate-fade-in">
      <div className="verify-header">
        <h3>🔒 Verify you own {info.hostname}</h3>
        <p>
          A <strong>{scope}</strong> scan sends test payloads and probes ports and paths. That is only
          allowed on sites you own or have permission to test. Prove control with one of these methods.
          Verification lasts 30 days.
        </p>
      </div>

      <div className="verify-tabs" role="tablist">
        <button type="button" role="tab" aria-selected={tab === 'file'}
          className={tab === 'file' ? 'active' : ''} onClick={() => setTab('file')}>
          Upload a file
        </button>
        <button type="button" role="tab" aria-selected={tab === 'dns'}
          className={tab === 'dns' ? 'active' : ''} onClick={() => setTab('dns')}>
          Add a DNS record
        </button>
      </div>

      {tab === 'file' ? (
        <div className="verify-body">
          <p>Create a text file on your site so it is served at this URL:</p>
          <CopyField label="File URL" value={info.file_url} />
          <p>The file must contain only this text:</p>
          <CopyField label="File content" value={info.file_content} />
        </div>
      ) : (
        <div className="verify-body">
          <p>At your DNS provider, add a TXT record:</p>
          <CopyField label="Name / host" value={info.dns_name} />
          <CopyField label="Type" value="TXT" />
          <CopyField label="Value" value={info.dns_value} />
        </div>
      )}

      {message && <p className="verify-message">{message}</p>}

      <div className="verify-actions">
        <button type="button" className="verify-primary" onClick={check} disabled={checking}>
          {checking ? 'Checking…' : 'Verify & start scan'}
        </button>
        <button type="button" className="verify-secondary" onClick={onCancel}>
          Cancel
        </button>
      </div>
      <p className="verify-hint">Don&apos;t own this site? Use the Quick scan. It is passive and works on any site.</p>
    </div>
  );
}
