# CyberSentry – Agentic AI for Cyber Patrolling & Digital Intelligence

**Tagline:** *Detect Connections. Discover Campaigns. Protect Citizens.*  
**Event:** TN Police Hackathon 2026 — Agentic AI for Cyber Patrolling & Digital Intelligence

CyberSentry is an AI-assisted cyber patrolling and digital intelligence platform designed to help authorised cybercrime investigation personnel ingest complaint data, extract and correlate cyber indicators, safely inspect suspicious websites, analyse domain and payment infrastructure, generate Scam DNA fingerprints, calculate explainable risk scores, discover linked fraud campaigns, verify AI findings via human review, preserve SHA-256 digital evidence, draft Section 79(3)(b) notices, and monitor domains periodically.

> **Investigative Principle:** Similarity scores, risk scores, AI classifications, network clusters, and SHA-256 hashes are investigative leads and integrity tools for authorised human review. They do **not** independently prove common ownership, website authenticity, or criminal activity.

---

## Contents

- [1. Implemented End-to-End Capabilities (a)–(p)](#1-implemented-end-to-end-capabilities-ap)
- [2. Agentic AI Architecture](#2-agentic-ai-architecture)
- [3. Six-Category Scam DNA Fingerprinting](#3-six-category-scam-dna-fingerprinting)
- [4. Technology Stack & Project Structure](#4-technology-stack--project-structure)
- [5. Installation & MySQL Configuration](#5-installation--mysql-configuration)
- [6. Environment Variables](#6-environment-variables)
- [7. Starting Backend & Frontend](#7-starting-backend--frontend)
- [8. Demo RBAC Accounts & Sample Datasets](#8-demo-rbac-accounts--sample-datasets)
- [9. Automated Tests](#9-automated-tests)
- [10. Limitations & Responsible Use](#10-limitations--responsible-use)

---

## 1. Implemented End-to-End Capabilities (a)–(p)

| Req | Module | Status | Key Capabilities |
|---|---|---|---|
| **(a)** | **NCRP Complaint Ingestion** | **Implemented** | CSV & XLSX upload, preview before import, auto & manual column mapping, duplicate detection, invalid row reporting, original upload preservation with SHA-256, downloadable JSON summary. |
| **(b)** | **Cyber Indicator Extraction** | **Implemented** | Extracts URLs, domains, IPv4, emails, phones, UPIs, merchant refs, payment links, Instagram, Facebook, Telegram, WhatsApp, crypto wallets; multilingual digit normalization; optional Ollama LLM adapter. |
| **(c)** | **Intelligence Correlation** | **Implemented** | Exact, `rapidfuzz` fuzzy/typosquatting, homoglyph look-alike (`1/l`, `0/o`), TLD variation, repeated payment/contact, social handle overlap, and grounded statuses (`New`, `Previously Reported`, `Blacklisted`, `Under Monitoring`, `Previously Actioned`, `Whitelisted/Benign`, `Unknown`). |
| **(d)** | **Website Investigation** | **Implemented** | Isolated read-only Playwright Chromium (`java_script_enabled=False`, `accept_downloads=False`), redirect history, HTTP status, title, form categorization, failure taxonomy, SSRF & DNS-rebinding guard. |
| **(e)** | **Domain & Infrastructure Intel** | **Implemented** | RDAP domain/IP (`rdap.org`), DNS `A/AAAA/NS/MX`, hosting/ASN, CDN hints, TLS issuer/subject/expiry, explicit data sources & unavailable field reporting without fabrication. |
| **(f)** | **Blacklist & Threat Intel** | **Implemented** | Local fictional watchlist DB + optional external threat-intel integration interface clearly distinguishing demo matches from live external feeds. |
| **(g)** | **Payment Infrastructure Intel** | **Implemented** | Detects UPI, QR, Bank Transfer, IMPS/NEFT/RTGS, Cards, Net Banking, Gateways, Wallets, Crypto, Payment Links; detects personal UPI commercial claims, unrelated payment redirects, and UTR/fee lures. |
| **(h)** | **Payment Risk Scoring** | **Implemented** | Dedicated `payment_risk_engine.py` (`0–100`, version `pay-v1.0`), configurable rule weights, completely separate from Website Risk Score. |
| **(i)** | **Website Red-Flag Assessment** | **Implemented** | 4-category rule engine (Domain/Infra, Website Content, Payment Infra, Intelligence Correlation) with severity, evidence, source, and review status. |
| **(j)** | **Website Risk & Red-Flag %** | **Implemented** | Separately reports Website Risk Score (`web-v2.0`), Red-Flag Percentage, Payment Risk Score, Scam DNA Similarity, and Evidence Coverage %. |
| **(k)** | **Website Classification** | **Implemented** | 21 fraud & benign categories with confidence, reasons, supporting evidence, and optional local LLM advisory. |
| **(l)** | **Human Verification & RBAC** | **Implemented** | Officer Verification Panel (Accept/Reject/Modify/Examine/Benign), per-flag review, audit trail (`audit_logs`), and 3 RBAC demo roles (`inspector.demo`, `supervisor.demo`, `analyst.demo`). |
| **(m)** | **Fraud & Infra Network** | **Implemented** | Persistent NetworkX graph linking domains, IPs, complaints, UPIs, contacts, social handles, payment gateways, SSL, NS, and hosting with stable persistent `campaign_code` IDs and React Flow filters. |
| **(n)** | **Digital Evidence Vault** | **Implemented** | Preserves rich investigation packages + screenshot SHA-256 hashes, live hash recomputation, and `evidence_verifications` audit trail. |
| **(o)** | **Section 79(3)(b) Draft Notices** | **Implemented** | Human-verification-gated generator selecting category-appropriate justification templates, embedding verified category, URLs/handles, and evidence refs; exports DOCX & PDF drafts. |
| **(p)** | **Periodic Monitoring & Export** | **Implemented** | `APScheduler` passive change checks (DNS, IP, SSL, HTTP, content hash, UPI, redirect, blacklist), alerts, pause/resume, CSV & XLSX exports. |

---

## 2. Agentic AI Architecture

1. **Complaint Analysis Agent** (`ncrp_ingestion_service.py`, `identifier_extractor.py`)
2. **Intelligence Correlation Agent** (`correlation_service.py`)
3. **Website Investigation Agent** (`inspector.py`, `technical_inspector.py`, `red_flag_engine.py`)
4. **Payment Intelligence Agent** (`payment_intel.py`, `payment_risk_engine.py`)
5. **Risk & Classification Agent** (`dna_engine.py`, `risk_engine.py`, `classification_engine.py`)
6. **Network Intelligence Agent** (`network_builder.py`)
7. **Evidence & Reporting Agent** (`evidence_service.py`, `report_service.py`, `notice_service.py`)
8. **Monitoring Agent** (`monitoring_service.py`)

---

## 3. Six-Category Scam DNA Fingerprinting

`Overall Similarity = (Text × 0.25) + (Structure × 0.20) + (Visual × 0.20) + (Payment × 0.20) + (Contact × 0.10) + (Technical × 0.05)`

- **Text (25%):** BeautifulSoup visible text + Scikit-learn TF-IDF (unigrams/bigrams) cosine similarity.
- **HTML Structure (20%):** Normalized structural tag vector cosine + DOM parent-child bigram Jaccard.
- **Visual (20%):** Pillow + ImageHash 64-bit `pHash`/`dHash` Hamming distance over Playwright viewport screenshots.
- **Payment (20%):** Weighted Jaccard overlap of UPI IDs & merchant/payment references.
- **Contact (10%):** Jaccard overlap of normalized phone numbers & email addresses.
- **Technical (5%):** Live DNS/TLS metadata when available (explicitly scored `0%` and marked unavailable on synthetic fixtures, never fabricated).

---

## 4. Technology Stack & Project Structure

- **Frontend:** React 18, Vite, Tailwind CSS, Lucide React, Recharts, React Flow
- **Backend:** Python 3.13, FastAPI, Uvicorn, SQLAlchemy 2.0, Pydantic v2, Playwright, BeautifulSoup4, Scikit-learn, ImageHash, Pillow, NetworkX, ReportLab, python-docx, openpyxl, APScheduler, RapidFuzz, dnspython, PyJWT, bcrypt
- **Database:** MySQL 8.0 (`database/schema.sql`, `database/seed.sql`, and safe runtime migration `backend/app/db_migrate.py`)

---

## 5. Installation & MySQL Configuration

1. Ensure MySQL 8.0 is running and execute [`database/schema.sql`](database/schema.sql) and [`database/seed.sql`](database/seed.sql), or create the `scamtrace_ai` database and let `db_migrate.py` apply non-destructive table/column migrations and idempotent seeding on startup.
2. Copy `.env.example` to `.env` and set your MySQL password:
   ```env
   MYSQL_HOST=127.0.0.1
   MYSQL_PORT=3306
   MYSQL_USER=root
   MYSQL_PASSWORD=your_mysql_password
   MYSQL_DATABASE=scamtrace_ai
   ```

---

## 6. Environment Variables

| Variable | Purpose | Default |
|---|---|---|
| `SECRET_KEY` | JWT signing key | Local dev secret |
| `MYSQL_HOST`, `MYSQL_PORT`, `MYSQL_USER`, `MYSQL_PASSWORD`, `MYSQL_DATABASE` | MySQL 8.0 connection (URL-safe via `URL.create`) | `127.0.0.1:3306`, `scamtrace_ai` |
| `SCAN_TIMEOUT_SECONDS` / `MAX_HTML_BYTES` | Playwright safety limits | `10` / `2097152` |
| `ENABLE_EXTERNAL_LIVE_SCAN` | Enable public-IP live inspection | `true` |
| `OLLAMA_BASE_URL` / `OLLAMA_MODEL` | Optional local LLM endpoint | `http://127.0.0.1:11434` / `llama3.2` |
| `THREAT_INTEL_API_URL` / `THREAT_INTEL_API_KEY` | Optional external blacklist feed | Empty (uses local demo watchlist) |
| `MONITOR_SCHEDULER_ENABLED` | Enable APScheduler periodic checks | `true` |

---

## 7. Starting Backend & Frontend

**Backend (`http://127.0.0.1:8000` | Swagger: `/docs`):**
```powershell
cd backend
pip install -r requirements.txt
playwright install chromium
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

**Frontend (`http://localhost:5173`):**
```powershell
cd frontend
npm install --legacy-peer-deps
npm run dev
```

---

## 8. Demo RBAC Accounts & Sample Datasets

**Password for all demo accounts:** `TNPolice@2026`

- `inspector.demo` — Cyber Patrolling Officer (`scan`, `ingest`, `verify`, `draft_notice`, `monitor`, `export`)
- `supervisor.demo` — Cyber Wing Supervisor (Full permissions including `approve_notice`)
- `analyst.demo` — Intelligence Analyst (`view`, `export` read-only)

**Sample Datasets:**
- NCRP uploads: `sample_data/ncrp_sample_complaints.csv` & `sample_data/ncrp_sample_complaints.xlsx`
- 6 synthetic local websites (`sample_websites/`): `invest-example.in`, `quick-profit-example.in`, `secure-return-example.in`, `tngov-relief-verify-example.in`, `invest-examp1e.in`, and benign control `chennai-library-benign-example.in`.

---

## 9. Automated Tests

```powershell
cd backend
python -m unittest tests\test_e2e_workflow.py -v
```
All 6 test suites (`test_01`–`test_06`) pass in `10.502s`, covering SSRF blocking, RBAC permissions, indicator extraction, payment risk separation, NCRP CSV/XLSX ingestion & duplicate skipping, 6-site inspection, persistent NetworkX clustering, officer verification, Section 79(3)(b) PDF/DOCX draft notices, SHA-256 evidence verification, monitoring + CSV/XLSX export, and ReportLab PDF reports.

---

## 10. Limitations & Responsible Use

- Fictional demonstration data is used for seeded complaints, blacklists, and synthetic `.in` websites.
- Local LLM (`Ollama`) and external threat-intel integrations are optional; when unconfigured or offline, deterministic pipelines remain active and AI/external-dependent capabilities are explicitly marked unavailable.
- Draft Section 79(3)(b) notices are templates requiring formal officer review, statutory validation, and manual issuance.
