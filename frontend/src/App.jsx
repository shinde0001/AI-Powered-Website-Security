import { useState, useEffect, useCallback } from 'react';
import './App.css';
import './components/DisclaimerPopup.css';
import './components/Header.css';
import './components/Footer.css';
import './components/SearchBar.css';
import './components/ScanScopeSelector.css';
import './components/ScanProgress.css';
import './components/ResultCard.css';
import './components/ResultsList.css';
import './components/SolutionModal.css';
import './components/ScanHistory.css';
import './components/VerifyPanel.css';
import './components/AttackPaths.css';
import DisclaimerPopup from './components/DisclaimerPopup';
import Header from './components/Header';
import Footer from './components/Footer';
import SearchBar from './components/SearchBar';
import ScanScopeSelector from './components/ScanScopeSelector';
import ScanProgress from './components/ScanProgress';
import ResultsList from './components/ResultsList';
import SolutionModal from './components/SolutionModal';
import ScanHistory from './components/ScanHistory';
import VerifyPanel from './components/VerifyPanel';
import { startScan } from './services/api';

function App() {
  const [disclaimerAccepted, setDisclaimerAccepted] = useState(false);
  const [scanScope, setScanScope] = useState('standard');
  const [scanning, setScanning] = useState(false);
  const [scanResult, setScanResult] = useState(null);
  const [activeScanId, setActiveScanId] = useState(null);
  const [error, setError] = useState(null);
  const [selectedFinding, setSelectedFinding] = useState(null);
  const [verifyUrl, setVerifyUrl] = useState(null);

  useEffect(() => {
    const accepted = localStorage.getItem('disclaimer_accepted');
    if (accepted === 'true') {
      setDisclaimerAccepted(true);
    }
    const savedScanId = sessionStorage.getItem('active_scan_id');
    if (savedScanId) {
      setActiveScanId(savedScanId);
      setScanning(true);
    }
  }, []);

  const handleDisclaimerAccept = () => {
    localStorage.setItem('disclaimer_accepted', 'true');
    setDisclaimerAccepted(true);
  };

  const handleScan = async (url) => {
    setError(null);
    setVerifyUrl(null);
    setScanResult(null);
    setActiveScanId(null);
    setScanning(true);

    try {
      const result = await startScan(url, scanScope);
      setActiveScanId(result.scan_id);
      sessionStorage.setItem('active_scan_id', result.scan_id);
    } catch (err) {
      if (err.code === 'verification_required') {
        setVerifyUrl(url);
      } else {
        setError(err.message);
      }
      setScanning(false);
    }
  };

  const handleScanComplete = useCallback((results) => {
    setScanning(false);
    setActiveScanId(null);
    sessionStorage.removeItem('active_scan_id');
    setScanResult(results);
  }, []);

  if (!disclaimerAccepted) {
    return <DisclaimerPopup onAccept={handleDisclaimerAccept} />;
  }

  return (
    <>
      <Header />
      <main className="dashboard-main">
        <section className="hero-section">
          <div className="container">
            <div className="hero-content animate-fade-in">
              <div className="hero-badge">🛡️ AI-Powered Security</div>
              <h1 className="hero-title">
                Website <span className="hero-title-accent">Security</span>
              </h1>
              <p className="hero-subtitle">
                Scan your website for security vulnerabilities. Get AI-powered explanations
                and step-by-step remediation guidance.
              </p>

              <SearchBar onScan={handleScan} isScanning={scanning} />
              <ScanScopeSelector scope={scanScope} onScopeChange={setScanScope} disabled={scanning} />

              {error && (
                <div className="error-message animate-fade-in">
                  <span className="error-icon">⚠️</span>
                  {error}
                </div>
              )}
            </div>

            {verifyUrl && !activeScanId && (
              <VerifyPanel
                url={verifyUrl}
                scope={scanScope}
                onVerified={() => handleScan(verifyUrl)}
                onCancel={() => setVerifyUrl(null)}
              />
            )}

            {activeScanId && (
              <ScanProgress 
                scanId={activeScanId} 
                targetUrl={document.getElementById('url-input')?.value || 'Website'} 
                scope={scanScope}
                onComplete={handleScanComplete}
              />
            )}

            {!activeScanId && scanResult && ['quick', 'standard', 'deep'].includes(scanResult.scan_scope) && (
              <ScanHistory results={scanResult} />
            )}

            {!activeScanId && scanResult && (
              <ResultsList results={scanResult} onSolve={setSelectedFinding} />
            )}
            
            {selectedFinding && (
              <SolutionModal 
                finding={selectedFinding} 
                onClose={() => setSelectedFinding(null)} 
              />
            )}
          </div>
        </section>

        {/* Enterprise Scope Footer */}
        <section className="security-disclaimer container">
          <div className="disclaimer-box glass">
            <p>
              <strong>🛡️ Passive &amp; Active Vulnerability Assessment</strong>
            </p>
            <p>
              This dashboard provides comprehensive analysis based on OWASP Top 10 standards. 
              Automated scans represent a point-in-time evaluation of your external attack surface. 
              Integrate these findings into your continuous DevSecOps pipeline for optimal security posture.
            </p>
          </div>
        </section>
      </main>
      <Footer />
    </>
  );
}

export default App;
