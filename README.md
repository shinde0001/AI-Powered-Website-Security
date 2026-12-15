# Parth.AI — AI-Powered Website Security 🛡️

![CI](https://github.com/shinde0001/AI-Powered-Website-Security/actions/workflows/ci.yml/badge.svg)

[Parth.AI Dashboard]<img width="1834" height="952" alt="Screenshot from 2026-08-05 15-35-01" src="https://github.com/user-attachments/assets/248ef282-db79-449b-aabd-1db96b7aba55" />
Parth.AI is a high-performance, stateless web security dashboard built with FastAPI, React (Vite), and Google Gemini. It empowers developers and security engineers to passively scan domains for common security misconfigurations and instantly receive AI-generated remediation guidance.

**Built with a "Secure-by-Design" Philosophy:**
- **Minimal Data:** Live scan results stay in memory. Only a small summary of each website scan (score and issue titles) goes to a local SQLite file for history. OSINT scans are never stored. Set `HISTORY_ENABLED=0` to turn history off.
- **SSRF Protection:** Every outbound connection (including each redirect hop) is checked after DNS resolution and refused if it points to a private, loopback, link-local or reserved address. This blocks redirect-based SSRF, DNS rebinding and IPv4-mapped IPv6 tricks.
- **Passive vs Active:** Quick scans are passive and work on any site. Standard and Deep scans send safe test payloads and probe ports and paths, so they require **proof of ownership**: a `/.well-known/parthai-verify.txt` file or a `parthai-verify=` DNS TXT record. Verification lasts 30 days. Set `VERIFY_REQUIRED=0` only for local testing.
- **Graceful AI Degradation:** If the Gemini API key is missing or rate-limited, the system gracefully degrades to standard scanner outputs.

## Architecture & Tech Stack

- **Backend:** FastAPI, `aiohttp` for async requests, `dnspython` for async DNS resolution.
- **Frontend:** React + Vite, Custom CSS Design System (Glassmorphism, severity-coded tokens).
- **AI Integration:** `google-genai` Python SDK utilizing `gemini-2.5-flash` for blazing-fast remediation insights.

## Features

- **3 Scan Scopes:** Quick (~30s), Standard (~2 min), Deep (~5 min).
- **30+ Scanners:**
  - HTTP Headers (HSTS, Content-Type-Options)
  - SSL/TLS Analyzer (Certificates, outdated TLS)
  - CSP & CORS Configuration
  - Cookie Security Flags
  - Clickjacking Protection (X-Frame-Options)
  - DNS Zone Transfer (AXFR) & Subdomain Takeovers
  - Email Security (SPF, DMARC)
  - Active Injection Testing (verified sites): crawls pages and forms, then
    tests each parameter for error-based SQLi and reflected XSS with context
    analysis (HTML / attribute / script)
  - Deep CVE & misconfiguration detection via the optional **nuclei** engine
  - Form Input Validation
- **Scan History & Diff:** Every rescan shows what changed since the last one (new issues, fixed issues, score change) and a score-over-time chart.
- **AI Remediation Modal:** Get step-by-step fix guides and contextual explanations powered by Gemini.

## Getting Started

### 1. Prerequisites
- Python 3.10+
- Node.js 18+
- (Optional) [nuclei](https://github.com/projectdiscovery/nuclei) on PATH for deep CVE detection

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

### 4. Run everything
From the project root, one command starts both servers:
```bash
python3 main.py
```
*Dashboard: `http://localhost:5173` · API: `http://localhost:8000`*

The scan store is in memory, so run the backend as a **single worker**.

### Run with Docker
```bash
cp .env.example backend/.env   # add your GEMINI_API_KEY
docker compose up --build
```
*Open `http://localhost:8080`. nginx serves the dashboard and forwards `/api` to the backend.*

### Tests
```bash
cd backend
python3 -m pytest tests
```

### 3. Frontend Setup
```bash
cd frontend
npm install
```

## OSINT Module

The dashboard also includes hidden Email and Phone OSINT scan modes. They look up public information about an email address or phone number.

**Use them only on identifiers you own or have explicit permission to investigate.** Profiling other people without consent may break privacy laws (GDPR, DPDP Act and others) and the terms of service of the sites queried.

## Disclaimer

**Built for defensive security assessment only.**
This tool helps improve your security posture but does not guarantee it. A passing scan does not mean a website is fully secure. For complete security assurance, consult a certified cybersecurity professional. AI-generated recommendations must be verified before applying to production.
