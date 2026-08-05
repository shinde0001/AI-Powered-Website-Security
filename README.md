# Parth.AI — AI-Powered Website Security Dashboard 🛡️

[Parth.AI Dashboard]<img width="1834" height="952" alt="Screenshot from 2026-08-05 15-35-01" src="https://github.com/user-attachments/assets/248ef282-db79-449b-aabd-1db96b7aba55" />
Parth.AI is a high-performance, stateless web security dashboard built with FastAPI, React (Vite), and Google Gemini. It empowers developers and security engineers to passively scan domains for common security misconfigurations and instantly receive AI-generated remediation guidance.

**Built with a "Secure-by-Design" Philosophy:**
- **Stateless Architecture:** No database. User data exists only in memory for the duration of the scan.
- **SSRF Protection:** Strict hostname validation, IP pinning, and rejection of internal network scanning (`127.0.0.1`, `10.0.0.0/8`, etc.).
- **Passive Scanning:** Scanners rely on headers, DNS records, and benign payloads to avoid disrupting target servers.
- **Graceful AI Degradation:** If the Gemini API key is missing or rate-limited, the system gracefully degrades to standard scanner outputs.

## Architecture & Tech Stack

- **Backend:** FastAPI, `aiohttp` for async requests, `dnspython` for async DNS resolution.
- **Frontend:** React + Vite, Custom CSS Design System (Glassmorphism, severity-coded tokens).
- **AI Integration:** `google-genai` Python SDK utilizing `gemini-2.5-flash` for blazing-fast remediation insights.

## Features

- **3 Scan Scopes:** Quick (~30s), Standard (~2 min), Deep (~5 min).
- **37 Active Scanners:**
  - HTTP Headers (HSTS, Content-Type-Options)
  - SSL/TLS Analyzer (Certificates, outdated TLS)
  - CSP & CORS Configuration
  - Cookie Security Flags
  - Clickjacking Protection (X-Frame-Options)
  - DNS Zone Transfer (AXFR) & Subdomain Takeovers
  - Email Security (SPF, DMARC)
  - Passive Injection Detection (XSS, SQLi, Open Redirect)
  - Form Input Validation
- **AI Remediation Modal:** Get step-by-step fix guides and contextual explanations powered by Gemini.

## Getting Started

### 1. Prerequisites
- Python 3.10+
- Node.js 18+

### 2. Backend Setup
```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Configure your API key
cp .env.example .env
# Edit .env and add your GEMINI_API_KEY
```

Run the backend server:
```bash
python3 main.py
```
*The API will be available at `http://localhost:8000`*

### 3. Frontend Setup
```bash
cd frontend
npm install
npm run dev
```
*The dashboard will be available at `http://localhost:5173`*

## Disclaimer

**Built for defensive security assessment only.**
This tool helps improve your security posture but does not guarantee it. A passing scan does not mean a website is fully secure. For complete security assurance, consult a certified cybersecurity professional. AI-generated recommendations must be verified before applying to production.
