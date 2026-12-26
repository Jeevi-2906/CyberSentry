# CyberSentry – Agentic AI for Cyber Patrolling & Digital Intelligence

**Tagline:** Detect. Correlate. Investigate. Protect.

**Event:** TN Police Hackathon 2026

CyberSentry is an AI-assisted cyber patrolling and digital intelligence prototype. It helps authorised investigators examine suspicious websites, compare website fingerprints, correlate digital identifiers with locally stored complaint records, visualise possible relationships and preserve investigation evidence.

The project includes a distinctive **Scam DNA fingerprinting** feature. It compares websites using textual content, HTML structure, visual appearance, payment identifiers, contact details and available technical information. This can help investigators identify similarities between websites even when their domain names or some visible details differ.

> **Important:** CyberSentry is an investigation-support prototype. Similarity scores, risk scores and graph connections are leads for human examination, not proof of fraud, common ownership or criminal activity.

---

## Contents

- [Problem Statement](#problem-statement)
- [Proposed Solution](#proposed-solution)
- [Current Features](#current-features)
- [Scam DNA Fingerprinting](#scam-dna-fingerprinting)
- [Investigation Workflow](#investigation-workflow)
- [System Architecture](#system-architecture)
- [Technology Stack](#technology-stack)
- [Project Structure](#project-structure)
- [Installation and Setup](#installation-and-setup)
- [Environment Configuration](#environment-configuration)
- [Run the Application](#run-the-application)
- [Demo Data](#demo-data)
- [API Documentation](#api-documentation)
- [Testing](#testing)
- [Hackathon Requirement Coverage](#hackathon-requirement-coverage)
- [Security, Limitations and Responsible Use](#security-limitations-and-responsible-use)
- [Planned Enhancements](#planned-enhancements)

---

## Problem Statement

Cybercrime complaints can contain useful digital indicators such as suspicious URLs, domains, phone numbers, email addresses and payment identifiers. These details may appear across multiple complaints and websites.

Investigators may need to examine each item separately, compare it with earlier information, inspect website content, collect evidence and identify possible connections. This work can be repetitive and time-consuming.

The hackathon problem statement calls for a locally deployable, AI-assisted platform that can ingest complaint data, extract and correlate cyber indicators, enrich website and payment intelligence, assess risk, preserve evidence, support human verification, prepare draft notices and monitor changes.

## Proposed Solution

CyberSentry brings several website investigation and correlation activities into one prototype.

The currently implemented workflow is:

1. An authorised officer signs in.
2. The officer selects a sample website or submits a URL for inspection.
3. The backend validates the URL and performs a controlled Playwright inspection.
4. The system extracts webpage text, HTML structure, visual information and selected identifiers.
5. The Scam DNA engine creates a six-category website fingerprint.
6. Fingerprints are compared to identify similarities.
7. A rule-based risk engine calculates an explainable investigative score.
8. Complaint records stored in the local database are checked for matching domains and identifiers.
9. NetworkX builds a graph of websites and shared indicators.
10. Evidence records and PDF investigation reports can be generated.

The complete hackathon workflow will require additional modules listed in the [requirement coverage](#hackathon-requirement-coverage) section.

---

## Current Features

The following describes functionality found in the repository. It does not imply that every requirement in the hackathon PDF is complete.

### 1. Officer Authentication

- Login through the FastAPI backend.
- JWT-based access token authentication.
- Password hashing using bcrypt.
- Authenticated API routes for investigation operations.

### 2. Website Investigation

- Accepts HTTP and HTTPS website URLs.
- Performs URL and hostname validation.
- Uses Playwright with Chromium for browser inspection.
- Disables JavaScript execution in the inspection context.
- Disables browser downloads.
- Captures website screenshots and extracts HTML for analysis.
- Includes local synthetic website fixtures for repeatable demonstrations.
- Supports live inspection when enabled in backend configuration.

### 3. Scam DNA Fingerprinting

Creates a digital fingerprint using six weighted categories:

| Category | Weight |
|---|---:|
| Text similarity | 25% |
| HTML structure similarity | 20% |
| Visual similarity | 20% |
| Payment details | 20% |
| Contact details | 10% |
| Technical details | 5% |
| **Total** | **100%** |

The engine records evidence availability for the fingerprint categories. Missing information should be treated as unavailable rather than as proof that two websites are safe or unrelated.

### 4. Identifier Extraction

The inspected implementation extracts selected identifiers from website text:

- UPI-like identifiers.
- Merchant/payment reference patterns.
- Indian mobile phone number patterns.
- Email addresses.

The current extractor does **not** provide the full social-media and contextual indicator extraction required by the hackathon document.

### 5. Website Similarity Analysis

- Text comparison using Scikit-learn-based text features and similarity.
- HTML structure comparison.
- Screenshot-based visual comparison using image hashing.
- Payment identifier overlap comparison.
- Contact identifier overlap comparison.
- Technical comparison using available DNS and TLS attributes.
- Weighted overall Scam DNA similarity score.
- Explanations and availability information for comparison factors.

### 6. Technical Inspection

The inspected technical module collects selected public DNS and TLS information, including:

- DNS A records.
- DNS nameserver records.
- TLS certificate issuer.
- TLS certificate subject.
- TLS certificate expiry information, when available.

This is not yet full domain intelligence. Registrar, RDAP registration dates, abuse contacts, MX records, ASN, hosting provider, CDN/proxy and historical DNS information are not all implemented in the inspected module.

### 7. Complaint Correlation

- Stores complaint records in MySQL.
- Supports adding a complaint record through the API.
- Compares website domains, UPI identifiers, phone numbers and email addresses against stored complaints.
- Returns matching evidence for related complaint records.

**Current limitation:** This is local database correlation. Automated NCRP XLSX/CSV ingestion and field mapping are not implemented in the inspected complaint route.

### 8. Explainable Website Risk Assessment

The current risk engine uses configurable rule-based factors, including:

- Cross-site Scam DNA similarity.
- Shared payment identifiers.
- Shared contact identifiers.
- Related complaint matches.
- Suspicious investment/lure terminology.

The engine produces a score from 0 to 100, a risk level and contributing factors.

This score is an investigative prioritisation indicator. It is not a calibrated probability that a website is fraudulent. It is also not the separate payment-risk percentage requested in the hackathon document.

### 9. Fraud Relationship Graph

NetworkX is used to connect:

- Website nodes.
- Extracted payment and contact identifier nodes.
- Website-to-website similarity relationships.

Connected website groups are used to represent possible related clusters. A shared identifier or similarity edge does not independently establish common ownership.

### 10. Evidence Integrity

- Stores investigation evidence records.
- Generates SHA-256 hashes for stored evidence payloads.
- Recalculates hashes during verification.
- Checks screenshot integrity when a screenshot hash is included in the evidence payload.

A matching SHA-256 hash supports integrity verification against the recorded hash. It does not independently prove the origin or authenticity of the original website.

### 11. Investigation Reports

- Generates PDF investigation reports using ReportLab.
- Includes investigation and website details.
- Includes risk assessment information.
- Includes related website and indicator information where available.
- Supports investigation notes and evidence references.

---

## Scam DNA Fingerprinting

Scam DNA is designed to help identify similarities between suspicious websites that may have changed their domain names, branding or contact details.

For each investigated website, the system extracts features from six categories.

| Category | Weight | What is compared |
|---|---:|---|
| Text | 25% | Extracted webpage text and keywords |
| HTML structure | 20% | HTML tags, headings, forms and structural signatures |
| Visual | 20% | Screenshot perceptual and difference hashes |
| Payment | 20% | Extracted UPI identifiers and payment references |
| Contact | 10% | Phone numbers and email addresses |
| Technical | 5% | Available DNS A/NS records and TLS certificate issuer |

The weighted comparison is calculated as:

```text
Scam DNA Similarity =
    (Text Similarity      × 0.25) +
    (Structure Similarity × 0.20) +
    (Visual Similarity    × 0.20) +
    (Payment Similarity   × 0.20) +
    (Contact Similarity   × 0.10) +
    (Technical Similarity × 0.05)
```

The result helps identify possible similarities and provides supporting comparison details. It should be reviewed alongside complaint records, source reliability and other evidence.

---

## Investigation Workflow

```mermaid
flowchart TD
    A[Officer Login] --> B[Select Sample Website or Submit URL]
    B --> C[URL Validation and Safety Checks]
    C --> D[Playwright Website Inspection]
    D --> E[Capture Screenshot and Extract HTML]
    E --> F[Extract Text and Digital Identifiers]
    F --> G[Generate Six-Category Scam DNA]
    G --> H[Compare Website Fingerprints]
    H --> I[Calculate Rule-Based Risk Score]
    F --> J[Correlate with Stored Complaints]
    H --> K[Build Fraud Relationship Graph]
    I --> L[Investigation Findings]
    J --> L
    K --> L
    L --> M[Preserve Evidence and Verify Hash]
    M --> N[Generate PDF Investigation Report]
    N --> O[Officer Review]
```

This diagram represents the current prototype workflow. NCRP file ingestion, external threat-intelligence checks, dedicated payment-risk assessment, formal human classification review, draft notices and periodic monitoring remain future work.

## System Architecture

```mermaid
flowchart TB
    subgraph UI[Frontend]
        A[React Application]
        B[Investigation Dashboard]
        C[Website Comparison and Network Views]
    end

    subgraph API[FastAPI Backend]
        D[Authentication and API Routes]
        E[Investigation Service]
        F[Scam DNA Engine]
        G[Risk Engine]
        H[Complaint Correlation Service]
        I[Evidence and Report Services]
    end

    subgraph Analysis[Analysis Components]
        J[Playwright Inspector]
        K[Text and HTML Analysis]
        L[Visual Hash Analysis]
        M[Identifier Extraction]
        N[DNS and TLS Inspection]
        O[NetworkX Graph Builder]
    end

    P[(MySQL Database)]
    Q[Local Screenshots and PDF Reports]

    A --> D
    B --> D
    C --> D
    D --> E
    E --> J
    J --> K
    J --> L
    K --> M
    K --> F
    L --> F
    M --> F
    N --> F
    F --> G
    E --> H
    F --> O
    G --> P
    H --> P
    O --> P
    I --> P
    I --> Q
```

The current implementation uses modular backend services and analysis components. The repository does not establish that eight autonomous LLM agents are implemented. The architecture should therefore be understood as a modular investigation pipeline, not as a fully autonomous multi-agent system.

---

## Technology Stack

| Component | Technology | Purpose |
|---|---|---|
| Frontend | React 18 | User interface |
| Frontend tooling | Vite | Development server and build |
| Styling | Tailwind CSS | UI styling |
| Charts | Recharts | Data visualisation |
| Graph UI | React Flow | Interactive graph interface |
| Icons | Lucide React | Interface icons |
| Backend | Python, FastAPI | API and application logic |
| API server | Uvicorn | Runs FastAPI |
| Database | MySQL | Persistent application records |
| ORM | SQLAlchemy | Database access |
| Browser inspection | Playwright, Chromium | Controlled website inspection |
| HTML parsing | BeautifulSoup4 | HTML and text processing |
| Text analysis | Scikit-learn | Text feature extraction and similarity |
| Image analysis | Pillow, ImageHash | Screenshot processing and hashing |
| Network analysis | NetworkX | Relationship graph construction |
| DNS | dnspython | DNS record lookup |
| Authentication | PyJWT, bcrypt | Token-based authentication and password hashing |
| PDF reports | ReportLab | Investigation report generation |
| Validation | Pydantic | Request and settings validation |

---

## Project Structure

The following is a high-level view of the main paths inspected in the repository. Check the repository itself for the complete and latest tree.

```text
CyberSentry/
├── backend/
│   ├── app/
│   │   ├── algorithms/
│   │   │   ├── inspector.py
│   │   │   ├── identifier_extractor.py
│   │   │   ├── text_similarity.py
│   │   │   ├── structure_similarity.py
│   │   │   ├── visual_similarity.py
│   │   │   ├── technical_inspector.py
│   │   │   ├── dna_engine.py
│   │   │   ├── risk_engine.py
│   │   │   └── network_builder.py
│   │   ├── routes/
│   │   ├── services/
│   │   │   ├── investigation_service.py
│   │   │   ├── complaint_service.py
│   │   │   ├── evidence_service.py
│   │   │   └── report_service.py
│   │   ├── config.py
│   │   ├── database.py
│   │   └── main.py
│   ├── tests/
│   └── requirements.txt
│
├── frontend/
│   ├── src/
│   └── package.json
├── database/
│   ├── schema.sql
│   └── seed.sql
├── sample_websites/
│   ├── invest_example/
│   ├── quick_profit_example/
│   └── secure_return_example/
├── screenshots/
├── reports/
├── .env.example
└── README.md
```

---

## Installation and Setup

### Prerequisites

Install the following before running the project:

- Git.
- Python compatible with the dependencies in `backend/requirements.txt`.
- Node.js and npm compatible with the frontend dependencies.
- MySQL Server.
- Chromium installed through Playwright.

The dependency files are the source of truth for compatible versions. The commands below are written for a Windows terminal such as PowerShell or Command Prompt.

### 1. Clone the repository

```bash
git clone https://github.com/Jeevi-2906/CyberSentry.git
cd CyberSentry
```

### 2. Create the MySQL database

Start MySQL and run the schema script from the project root:

```bash
mysql -u root -p < database/schema.sql
```

Load the fictional demonstration data:

```bash
mysql -u root -p < database/seed.sql
```

The schema creates the `scamtrace_ai` database. The seed file contains fictional sample websites, complaint records and a demo officer account.

### 3. Configure backend environment variables

Create a `.env` file in the project root, alongside the `backend`, `frontend` and `database` folders.

Use `.env.example` as the starting point and configure the MySQL connection and application settings. Do not commit `.env`.

At minimum, review the database settings and `SECRET_KEY` configuration before running the application.

### 4. Set up the backend

Open a terminal in the project root:

```bash
cd backend
python -m venv .venv
```

Activate the environment on Windows:

**Command Prompt**

```bash
.venv\Scripts\activate
```

**PowerShell**

```powershell
.\.venv\Scripts\Activate.ps1
```

Install backend dependencies:

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Install Playwright Chromium:

```bash
playwright install chromium
```

Run the backend:

```bash
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Backend base URL:

```text
http://127.0.0.1:8000
```

### 5. Set up the frontend

Open a second terminal from the project root:

```bash
cd frontend
npm install
npm run dev
```

The Vite development server is configured for:

```text
http://localhost:5173
```

If the frontend cannot connect to the backend, check the API base URL configuration in the frontend source and confirm that the backend is running.

---

## Environment Configuration

The backend settings are defined in `backend/app/config.py` and loaded from a root-level `.env` file.

The settings inspected include:

| Setting | Purpose |
|---|---|
| `SECRET_KEY` | JWT signing secret |
| `MYSQL_HOST` | MySQL server host |
| `MYSQL_PORT` | MySQL server port |
| `MYSQL_USER` | MySQL username |
| `MYSQL_PASSWORD` | MySQL password |
| `MYSQL_DATABASE` | Database name |
| `DATABASE_URL` | Optional SQLAlchemy database URL |
| `CORS_ORIGINS` | Allowed frontend origins |
| `SCAN_TIMEOUT_SECONDS` | Website scan timeout |
| `MAX_HTML_BYTES` | Maximum HTML content size |
| `ENABLE_EXTERNAL_LIVE_SCAN` | Enables or disables external live website inspection |

Use values appropriate for your local environment. The database name created by the supplied schema is `scamtrace_ai`.

**Security note:** The inspected `config.py` currently defines a fallback JWT secret in source code. Replace this with a required, strong environment-provided secret before deployment. Do not reuse the demonstration secret or commit real credentials.

---

## Run the Application

1. Start MySQL.
2. Start the FastAPI backend from the `backend` directory.
3. Start the React frontend from the `frontend` directory.
4. Open `http://localhost:5173`.
5. Sign in using the demo account only if the database seed data has been loaded.
6. Select the supplied sample websites and run an investigation.
7. Review the Scam DNA comparison, risk assessment, complaint matches, graph, evidence and PDF report.

### Demo Login

The seed data contains a fictional demonstration officer account:

| Field | Value |
|---|---|
| Username | `inspector.demo` |
| Password | `TNPolice@2026` |
| Badge number | `TNCC-DEMO-2026` |

These credentials are public demonstration credentials, not secure production credentials. Replace or remove the demo account before any real deployment.

---

## Demo Data

The repository includes three synthetic website fixtures:

- `invest-example.in`
- `quick-profit-example.in`
- `secure-return-example.in`

The MySQL seed script also inserts fictional complaint records for demonstrating indicator correlation.

These records are **synthetic demonstration data**. They are not real NCRP complaints, police records, verified victims, confirmed scam domains or actual threat-intelligence findings.

For a repeatable demo, investigate the supplied sample websites first. Their local fixture content is used by the inspector instead of relying on live availability of those example domains.

---

## API Documentation

When the backend is running, FastAPI provides interactive API documentation at:

```text
http://127.0.0.1:8000/docs
```

The backend includes API route groups for authentication, dashboard data, investigations, Scam DNA, network analysis, complaints, alerts, evidence, reports and settings.

Use the interactive documentation to inspect the exact request and response schemas exposed by the running version.

Health check:

```text
GET http://127.0.0.1:8000/api/health
```

---

## Testing

An end-to-end test file is present at:

```text
backend/tests/test_e2e_workflow.py
```

It sets up an isolated SQLite test database and contains checks for URL safety validation and a demonstration investigation workflow.

Run it from the `backend` directory:

```bash
python -m unittest discover -s tests -v
```

**Test status:** The presence of a test file does not mean the tests have passed in every environment. Run the command locally and review the output before reporting test success. Browser tests may also require Playwright Chromium to be installed.

---

## Hackathon Requirement Coverage

The table below compares the inspected repository implementation with the requirements in the TN Police Hackathon PDF. “Partial” means that only some related functionality is present; it does not mean the full requirement is satisfied.

| PDF requirement | Current repository evidence | Status |
|---|---|---|
| **(a) Daily NCRP complaint ingestion** | Complaint records can be stored and correlated locally. No XLSX/CSV ingestion route was found in the inspected complaint API. | **Not implemented** |
| **(b) Cyber indicator extraction** | Extracts selected UPI-like IDs, merchant references, phone numbers and emails from website text. Full URL/domain/social profile/contextual extraction is not present in the inspected extractor. | **Partially implemented** |
| **(c) Intelligence correlation** | Exact domain, UPI, phone and email matching against local complaint records; website similarity comparison. No complete look-alike/TLD intelligence or full status lifecycle was verified. | **Partially implemented** |
| **(d) Website access, content and screenshot evidence** | Playwright inspection, screenshot and HTML capture, URL validation and local sample fixtures are present. Full redirect/status/failure-reason evidence coverage and hardened live browsing need further verification. | **Partially implemented** |
| **(e) Domain intelligence** | DNS A/NS records and selected TLS certificate fields are collected. RDAP, registrar, MX, ASN, hosting, abuse contacts and historical DNS are not present in the inspected technical module. | **Partially implemented** |
| **(f) Blacklisted domain identification** | No authorised external blacklist or threat-intelligence integration was verified. | **Not implemented** |
| **(g) Payment mode and infrastructure intelligence** | Selected UPI-like identifiers and merchant references are extracted from text. Full payment mode, gateway, QR and beneficiary analysis is not present in the inspected extractor. | **Partially implemented** |
| **(h) Payment risk scoring** | The current general website risk engine includes shared payment identifiers, but a separate payment risk engine and payment-risk percentage were not found. | **Not implemented** |
| **(i) Website red-flag assessment** | The current risk engine includes similarity, shared identifiers, complaint matches and lure terminology. It does not implement the full domain/content/payment/intelligence red-flag catalogue. | **Partially implemented** |
| **(j) Red-flag percentage and risk score** | A rule-based 0–100 website investigative score and risk level are present. A complete applicable-criteria count and weighted red-flag percentage were not verified. | **Partially implemented** |
| **(k) Website/fraud type classification** | Website records have categories, but a full evidence-based classification engine covering the PDF categories was not verified. | **Not implemented** |
| **(l) Human verification** | Investigation notes exist, but the required accept/reject/modify classification and red-flag review workflow was not verified. | **Not implemented** |
| **(m) Infrastructure correlation** | Graphs connect websites through extracted identifiers and similarity results. IP, nameserver, certificate and payment infrastructure relationship nodes are not fully implemented. | **Partially implemented** |
| **(n) Website and payment evidence** | Evidence payloads and screenshot integrity checks are present. The full required evidence package, including all payment/QR/source metadata, was not verified. | **Partially implemented** |
| **(o) Draft Section 79(3)(b) notices** | No notice generation module was found in the inspected repository paths. | **Not implemented** |
| **(p) Periodic monitoring** | Investigation history exists, but a scheduled monitoring engine with change detection, alerts and CSV/XLSX exports was not verified. | **Not implemented** |

### Overall assessment

The repository contains a working foundation for website investigation, Scam DNA comparison, local complaint correlation, graph visualisation, evidence integrity and PDF reporting.

It does **not yet demonstrate complete compliance** with the hackathon requirement document. The highest-priority additions are NCRP file ingestion, full indicator extraction, authorised blacklist checks, payment intelligence and scoring, officer verification, draft notice generation and scheduled monitoring.

---

## Security, Limitations and Responsible Use

### Website inspection safety

The inspector includes checks for non-public IP addresses and selected restricted hostnames. Playwright inspection disables JavaScript and downloads, and the code includes request-routing restrictions.

However, the current implementation should not be described as a fully hardened browser sandbox. Before use against untrusted live websites, strengthen and test:

- Redirect-by-redirect URL and IP validation.
- DNS rebinding protections between validation and connection.
- IPv4 and IPv6 edge cases.
- Every browser request, subresource and navigation target.
- Network egress restrictions at the operating-system or container level.
- Browser process isolation, resource limits and cleanup.
- Strict timeouts and safe failure recording.

### Credentials and deployment

- Replace the fallback JWT secret in `backend/app/config.py`.
- Use environment variables for secrets.
- Do not commit `.env` files, database passwords or production credentials.
- Replace demonstration login credentials before deployment.
- Restrict CORS origins to the deployed frontend.
- Use HTTPS and appropriate access controls for any deployed environment.

### Intelligence and evidence

- Use only authorised complaint datasets and threat-intelligence sources.
- Clearly record the source and timestamp of external intelligence when integrations are added.
- Do not treat a blacklist match as conclusive proof of fraud.
- Do not infer common ownership solely from shared hosting, a CDN or a shared IP address.
- Do not submit credentials, personal information or payments to investigated websites.
- Keep synthetic demo records separate from real operational records.
- Require authorised human review before enforcement, blocking or legal action.

### Prototype limitations

- NCRP spreadsheet ingestion is not currently implemented.
- External blacklist integration is not currently implemented.
- Domain intelligence is limited to selected DNS and TLS fields.
- Payment analysis is limited to selected identifiers extracted from text.
- Risk scoring is rule-based and is not a calibrated fraud probability.
- The inspected repository does not demonstrate a locally hosted LLM or a fully autonomous multi-agent runtime.
- Periodic monitoring and draft legal notice generation remain to be developed.

---

## Planned Enhancements

The following work would move CyberSentry closer to the full hackathon specification:

1. **NCRP ingestion:** CSV/XLSX upload, column mapping, validation, duplicate detection and safe database import.
2. **Expanded indicator extraction:** URLs, domains, social media profiles, Instagram/Facebook/Telegram/WhatsApp identifiers, payment links and contextual extraction.
3. **Intelligence status management:** New, Previously Reported, Blacklisted, Under Monitoring, Previously Actioned and Whitelisted/Benign.
4. **Authorised threat intelligence:** Configurable blacklist and threat-intelligence sources with source reliability and timestamps.
5. **Domain enrichment:** RDAP, registrar, creation/expiry dates, MX, ASN, hosting, abuse contacts and authorised historical DNS.
6. **Payment intelligence:** Passive detection of UPI, QR, bank transfer, cards, gateways, wallets, crypto, gift cards and payment links.
7. **Separate payment risk engine:** Configurable weighted payment red flags and an explainable payment risk percentage.
8. **Website classification:** Evidence-backed website and fraud categories with confidence and explanations.
9. **Human verification:** Officer accept/reject/modify actions, remarks, evidence references and review history.
10. **Infrastructure graph:** Domain, IP, nameserver, TLS, payment and complaint relationships with evidence-backed edge types.
11. **Draft notices:** Human-verified Section 79(3)(b) draft notice generation in DOCX/PDF for legal review.
12. **Periodic monitoring:** Scheduled checks for DNS, IP, TLS, content, payment and blacklist changes, with alerts and CSV/XLSX export.
13. **Local AI support:** Add a configurable local model for contextual complaint analysis and classification, with deterministic fallback and transparent explanations.
14. **Security hardening:** Strong secrets, SSRF/DNS rebinding protections, role-based access, audit logs and controlled evidence access.

---

## Disclaimer

CyberSentry is an AI-assisted cyber investigation and intelligence support prototype. Its findings and risk scores are intended to assist authorised investigators and require human verification. AI-generated findings are not conclusive proof of criminal activity. Draft legal notices, when implemented, must undergo appropriate legal and officer review before use.

---

## Contribution

Contributions should be made through focused changes with clear descriptions and appropriate tests. Do not include real complainant information, credentials, private investigation data or other sensitive information in commits, issues or pull requests.

## License

No license statement is made here. Add a license only after choosing and adding the appropriate license file to the repository.

---

**CyberSentry – Detect. Correlate. Investigate. Protect.**
