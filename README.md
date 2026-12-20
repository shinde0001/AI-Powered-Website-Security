<div align="center">

# 🛡️ Parth.AI — AI-Powered Website Security Scanner

**Find security weaknesses in your website and get clear, AI-written steps to fix them.**

[![CI](https://github.com/shinde0001/AI-Powered-Website-Security/actions/workflows/ci.yml/badge.svg)](https://github.com/shinde0001/AI-Powered-Website-Security/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![Gemini](https://img.shields.io/badge/AI-Google%20Gemini-8E75B2?logo=googlegemini&logoColor=white)

<img width="1834" height="952" alt="Parth.AI dashboard" src="https://github.com/user-attachments/assets/248ef282-db79-449b-aabd-1db96b7aba55" />

</div>

---

## Overview

Parth.AI is a full-stack web security scanner. Enter a URL and it runs up to **38 security checks**: HTTP headers, TLS, cookies, CSP, CORS, DNS and email security, exposed files, injection flaws, and known CVEs through the [nuclei](https://github.com/projectdiscovery/nuclei) engine. Each finding comes with a severity, evidence, an OWASP Top 10 reference, and a step-by-step fix guide written by Google Gemini.

The scanner is built to be safe to run. **Passive** scans work on any public site. **Active** scans, which send test inputs, run only after you prove you own the site. The scanner itself is hardened against being misused to reach internal networks (SSRF).

## Table of Contents

- [Features](#features)
- [Scan Modes](#scan-modes)
- [Architecture](#architecture)
- [Getting Started](#getting-started)
  - [Troubleshooting](#troubleshooting)
- [Configuration](#configuration)
- [API Reference](#api-reference)
- [Security Design](#security-design)
- [Project Structure](#project-structure)
- [Testing](#testing)
- [Responsible Use](#responsible-use)

## Features

| | |
|---|---|
| **38 security checks** | Headers, TLS, cookies, CSP, CORS, clickjacking, DNS and subdomains, SPF/DMARC, open ports, exposed files, CMS and outdated software, and more |
| **Active injection testing** | Crawls pages and GET forms, then tests each parameter for error-based SQL injection and reflected XSS, including *where* the input lands (HTML, attribute or script) |
| **CVE detection** | Optional integration with the nuclei engine and its community templates |
| **Attack paths** | Chains related findings into a multi-step attack story (e.g. XSS + no CSP + readable cookie → session theft) and names the one finding to fix first. Falls back to a rule-based analysis without AI |
| **AI fix guides** | Gemini explains each finding and gives fix steps, best practices and references. Falls back to built-in guidance if AI is unavailable |
| **Security score** | A 0–100 score with a transparent breakdown. Unconfirmed findings cost half the points of confirmed ones |
| **Scan history & diff** | Every rescan shows new issues, fixed issues and the score change, plus a score-over-time chart |
| **Email OSINT** | Enter an email to see public data about it: Gravatar profile, the same username on 60+ platforms, registrations (holehe), known data breaches, GitHub commits, PGP keys and, for company domains, DNS, WHOIS and certificates. Sites that block the check are listed as "could not check", never as "not found" |
| **Phone OSINT** | Number formats, country, carrier, line type and timezone, SIM-swap advice, optional NumVerify data, and links for a manual search |
| **PDF reports** | Download a report of any scan |

## Scan Modes

| Mode | Checks | Type | What it does |
|---|---|---|---|
| ⚡ **Quick** | 5 | Passive | Reads headers, cookies, TLS, CSP and CORS, like a normal visitor |
| 🔍 **Standard** | 16 | Active | Adds injection, open-redirect, port, DNS and email-security checks |
| 🛡️ **Deep** | 38 | Active | Adds path discovery, CMS, auth, CSRF, misconfiguration checks and nuclei |

Active checks are **non-destructive**. They never submit forms that change data (POST), never send write or delete requests, and are rate-limited.

## Architecture

```mermaid
flowchart LR
    U[Browser<br/>React + Vite] -->|/api| A[FastAPI backend]
    A --> O[Scan orchestrator<br/>38 async scanners]
    O --> S[SSRF-safe HTTP client]
    S --> T[(Target website)]
    O --> N[nuclei engine<br/>optional]
    A --> G[Google Gemini<br/>fix guides]
    A --> H[(SQLite<br/>history)]
```

- **Backend:** Python, FastAPI, `aiohttp`, `dnspython`, BeautifulSoup, `slowapi` for rate limiting
- **Frontend:** React 19, Vite, custom CSS design system, `jsPDF` for reports
- **AI:** `google-genai` SDK with the `gemini-flash-lite-latest` model
- **Storage:** live results in memory; scan summaries in SQLite
- **Delivery:** Docker Compose (nginx + backend) and GitHub Actions CI

## Getting Started

### Prerequisites

- Python 3.10+ with the `venv` module (on Debian/Ubuntu: `sudo apt install python3-venv`)
- Node.js 18+
- A free [Gemini API key](https://aistudio.google.com/app/apikey) (optional, for AI fix guides)
- [nuclei](https://github.com/projectdiscovery/nuclei) on your `PATH` (optional, for CVE detection)

### Run locally

```bash
# 1. Clone
git clone https://github.com/shinde0001/AI-Powered-Website-Security.git
cd AI-Powered-Website-Security

# 2. Backend
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp ../.env.example .env        # then add your GEMINI_API_KEY
cd ..

# 3. Frontend
cd frontend
npm install
cd ..

# 4. Start both servers
python3 main.py
```

Open **http://localhost:5173**. The API runs at http://localhost:8000.

`main.py` uses the first Python that has the backend packages installed: `backend/venv`, then `backend/.venv`, then the Python you ran it with. It prints which one it chose. If none has them, it stops and tells you what to install.

Press **Ctrl+C** once to stop both servers. If either server crashes, the launcher stops the other one too and exits with code 1, so you never end up with a dashboard that loads but cannot scan.

### Troubleshooting

| Problem | Fix |
|---|---|
| `ModuleNotFoundError: No module named 'fastapi'` | The venv has no packages. Run `backend/venv/bin/pip install -r backend/requirements.txt` |
| `backend/venv/bin` has no `pip` | The venv was created without `python3-venv`. Install it, then `rm -rf backend/venv && python3 -m venv backend/venv` and install the requirements again |
| `Port 5173 is in use` or `address already in use` on 8000 | An old run is still going. Find it with `ps -ef \| grep -E "main.py\|vite\|uvicorn"` and stop it with `kill <pid>` |

### Run with Docker

```bash
cp .env.example backend/.env   # then add your GEMINI_API_KEY
docker compose up --build
```

Open **http://localhost:8080**. nginx serves the dashboard and forwards `/api` to the backend. Scan history is kept in a Docker volume. The image does not include nuclei.

## Configuration

All settings are environment variables. Put them in `backend/.env` or set them in your shell.

| Variable | Default | Description |
|---|---|---|
| `GEMINI_API_KEY` | — | Gemini key for AI fix guides. Without it, built-in guidance is used |
| `FRONTEND_ORIGIN` | `http://localhost:5173` | The only origin allowed by CORS |
| `HISTORY_ENABLED` | `1` | Save scan summaries for history and diffs |
| `HISTORY_DB_PATH` | `backend/data/history.db` | Location of the SQLite database |
| `MAX_BODY_BYTES` | `2097152` | Largest response body a scanner reads (2 MB) |
| `NUCLEI_BIN` | `nuclei` | Path to the nuclei binary |
| `NUCLEI_TAGS` | `cve,misconfiguration,exposure,tech,ssl` | nuclei template tags to run |
| `NUCLEI_RATE_LIMIT` | `40` | Maximum nuclei requests per second |
| `HIBP_API_KEY` | — | Have I Been Pwned API key for richer breach data. Without it, XposedOrNot is used |
| `NUMVERIFY_API_KEY` | — | NumVerify key for enhanced phone carrier intelligence |
| `RELOAD` | `1` | Auto-reload the backend on code changes (development) |
| `VITE_API_BASE_URL` | `http://localhost:8000/api` | Frontend build setting: where the API lives |

## API Reference

| Method | Endpoint | Rate limit | Description |
|---|---|---|---|
| `POST` | `/api/scan` | 5/min | Start a scan: `{"url": "...", "scan_scope": "quick" \| "standard" \| "deep"}` |
| `GET` | `/api/scan/{id}/results` | — | Scan status and results (kept for 1 hour) |
| `GET` | `/api/history?url=...&scope=...` | 30/min | Score history for a site |
| `POST` | `/api/solution` | 10/min | AI fix guide for one finding |
| `GET` | `/api/scan/{id}/attack-paths` | 10/min | Chains the scan's findings into attack paths |
| `GET` | `/api/health` | — | Service status |

## Security Design

The scanner makes requests to sites chosen by users, so it is built not to become an attack tool itself:

- **SSRF protection.** Every HTTP request from the built-in scanners, including each redirect hop, is checked *after* DNS resolution. It connects only to public addresses. This blocks private, loopback, link-local and cloud-metadata addresses, DNS rebinding and IPv4-mapped IPv6 tricks.
- **nuclei sandboxing.** nuclei runs as a separate program, so it is started with `-restrict-local-network-access` to keep it off private networks.
- **Bounded resources.** Response bodies are capped at 2 MB, each scanner has a timeout, crawls are limited, and stored results expire.
- **Hardened API and UI.** Strict CORS, per-IP rate limits, request-size limits, unguessable scan IDs, no internal error details in responses, and security headers on every response (CSP, anti-framing, nosniff) from both the API and nginx.
- **Minimal data.** Full results stay in memory for one hour. Only a short summary (score and issue titles) is saved for history. Email and phone OSINT scans are never saved.

## Project Structure

```
├── backend/
│   ├── ai/            # Gemini integration and fallback guidance
│   ├── api/           # FastAPI routes and Pydantic schemas
│   ├── middleware/    # Security headers, request limits, rate limiting
│   ├── scanner/       # 38 scanners + orchestrator (osint/ for OSINT modes)
│   ├── utils/         # SSRF-safe HTTP, crawler, history
│   ├── tests/         # pytest suite
│   └── main.py        # Backend entry point
├── frontend/
│   └── src/
│       ├── components/  # Dashboard UI (results, history, scan progress, …)
│       ├── services/    # API client
│       └── utils/       # PDF report, severity styles
├── docker-compose.yml
└── main.py            # Starts backend and frontend together
```

## Testing

```bash
cd backend
pip install pytest httpx
python3 -m pytest tests
```

The suite covers URL validation, SSRF blocking, scoring, history diffs, the crawler, nuclei parsing and memory limits. CI runs it, along with the frontend lint and build, on every push.

## Responsible Use

> **Only scan websites you own or have written permission to test.**

Quick scans are passive. Standard and Deep scans actively probe the target, and running them against systems you do not control may break laws and terms of service.

The dashboard also has hidden **email and phone OSINT** modes that look up public information. Use them only on identifiers you own or are authorised to investigate. Profiling people without consent may break privacy laws such as GDPR and India's DPDP Act.

A passing scan does not prove a site is secure. Always verify AI-generated advice before you apply it to production.
