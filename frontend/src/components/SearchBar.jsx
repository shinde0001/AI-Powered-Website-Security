import { useState } from 'react';

/**
 * URL input with client-side validation and scan trigger.
 */
export default function SearchBar({ onScan, isScanning }) {
  const [url, setUrl] = useState('');
  const [validationError, setValidationError] = useState('');

  const validateUrl = (value) => {
    if (!value.trim()) return 'Please enter a website URL.';
    if (value.length > 2048) return 'URL is too long (max 2048 characters).';

    // Hidden Easter Egg: Allow email addresses
    if (value.includes('@') && !value.toLowerCase().startsWith('http')) {
      // Basic email regex
      const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
      if (!emailRegex.test(value)) return 'Invalid email format.';
      return '';
    }
    
    // Hidden Easter Egg: Allow international phone numbers
    if (value.startsWith('+')) {
      const phoneRegex = /^\+[1-9]\d{6,14}$/;
      if (!phoneRegex.test(value.replace(/\s+/g, ''))) return 'Invalid phone number format. Must start with + and country code.';
      return '';
    }

    // Block dangerous schemes
    const lower = value.toLowerCase().trim();
    if (
      lower.startsWith('javascript:') ||
      lower.startsWith('file:') ||
      lower.startsWith('data:') ||
      lower.startsWith('ftp:')
    ) {
      return 'Only HTTP and HTTPS URLs are allowed.';
    }

    // Basic format check
    const withScheme = lower.startsWith('http://') || lower.startsWith('https://') ? lower : `https://${lower}`;
    try {
      const parsed = new URL(withScheme);
      if (!parsed.hostname.includes('.')) return 'Please enter a valid domain (e.g., example.com).';
      if (['localhost', '127.0.0.1', '0.0.0.0'].includes(parsed.hostname)) {
        return 'Scanning localhost is not allowed.';
      }
    } catch {
      return 'Invalid URL format.';
    }

    return '';
  };

  const handleSubmit = (e) => {
    e.preventDefault();
    const error = validateUrl(url);
    if (error) {
      setValidationError(error);
      return;
    }
    setValidationError('');
    onScan(url.trim());
  };

  return (
    <form className="search-bar" onSubmit={handleSubmit}>
      <div className="search-input-wrapper">
        <span className="search-icon">🔍</span>
        <input
          id="url-input"
          type="text"
          className="search-input"
          placeholder="Enter website URL (e.g., example.com)"
          value={url}
          onChange={(e) => {
            setUrl(e.target.value);
            if (validationError) setValidationError('');
          }}
          disabled={isScanning}
          autoComplete="off"
          spellCheck={false}
        />
        <button
          id="scan-btn"
          type="submit"
          className="btn btn-primary scan-btn"
          disabled={isScanning || !url.trim()}
        >
          {isScanning ? (
            <>
              <span className="scan-spinner"></span>
              Scanning...
            </>
          ) : (
            'Scan Now'
          )}
        </button>
      </div>
      {validationError && (
        <p className="search-error">{validationError}</p>
      )}
    </form>
  );
}
