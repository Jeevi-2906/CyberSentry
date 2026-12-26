# CyberSentry – AI-Based Cyber Patrolling & Digital Intelligence

**Tagline:** *Detect Connections. Discover Campaigns. Protect Citizens.*

**Event:** TN Police Hackathon 2026 – AI-Based Cyber Patrolling and Digital Intelligence

---

## 1. Project Overview

CyberSentry is an AI-assisted cyber investigation and digital intelligence platform designed to help cybercrime investigation teams identify suspicious websites, discover connections between potentially fraudulent websites, and analyse digital evidence.

The platform uses a multi-factor **Scam DNA fingerprinting system** to compare websites based on their textual content, HTML structure, visual appearance, payment identifiers, contact details, and technical information.

It also uses graph-based correlation to identify potentially connected websites and discover coordinated fraud campaigns.

CyberSentry provides an investigation dashboard where officers can inspect websites, review similarity results, correlate complaint indicators, examine fraud networks, preserve evidence, and generate investigation reports.

> **Investigative Principle:** Similarity scores and network connections are indicators for further investigation. They do not independently establish common ownership, authenticity, or criminal activity. Final decisions require authorised human verification.

---

## 2. Key Features

### 2.1 Website Investigation
- Submit suspicious website URLs for investigation.
- Inspect publicly accessible websites using Playwright.
- Use controlled, read-only browser inspection.
- Capture website screenshots.
- Extract website text and HTML structure.
- Identify suspicious payment and contact identifiers.
- Collect available DNS and SSL information.

### 2.2 Six-Category Scam DNA Fingerprinting

Each investigated website receives a digital fingerprint based on six characteristics:

| Fingerprint Category | Weight |
|---|---:|
| Text Similarity | 25% |
| HTML Structure | 20% |
| Visual Appearance | 20% |
| Payment Details | 20% |
| Contact Details | 10% |
| Technical Details | 5% |

The system compares fingerprints to identify websites that may share similar content, structure, payment information, or contact details.

### 2.3 Explainable Website Comparison
- Compare two website fingerprints.
- Calculate weighted similarity scores.
- Identify matching UPI IDs and merchant references.
- Identify shared phone numbers and email addresses.
- Display matching keywords and text snippets.
- Compare website screenshots.
- Explain why two websites were connected.
- Display evidence coverage for unavailable fingerprint categories.

### 2.4 Fraud Campaign Discovery
- Build a relationship graph using NetworkX.
- Represent websites, payment identifiers, phone numbers, and email addresses as connected nodes.
- Identify shared digital identifiers.
- Discover connected website groups.
- Visualise potential fraud campaigns through an interactive graph.

### 2.5 Citizen Complaint Correlation
- Store demonstration complaint records.
- Compare complaint domains against investigated websites.
- Identify matching UPI IDs, phone numbers, and email addresses.
- Display matching evidence.
- Add fictional demonstration complaints through the interface.

**Current scope:** Complaint correlation works with manually stored demonstration records. Automated NCRP XLSX/CSV ingestion is planned.

### 2.6 Explainable Risk Assessment
- Calculate weighted website risk scores.
- Identify suspicious investment-related terminology.
- Consider shared payment identifiers and contact details.
- Consider complaint matches and website similarity.
- Categorise results into Critical, High, Medium, and Low risk levels.
- Display contributing factors and supporting evidence.

### 2.7 Digital Evidence Vault
- Preserve website screenshots and investigation artifacts.
- Generate SHA-256 evidence hashes.
- Recalculate hashes to verify evidence integrity.
- Maintain evidence records associated with investigations.

### 2.8 Investigation Reports
- Generate investigation reports in PDF format.
- Include website details and risk assessment summaries.
- Display related complaint matches.
- Include evidence hash information.
- Allow officers to add investigation notes.
- Download reports for further review.

### 2.9 Officer Dashboard and Alerts
- View investigation statistics.
- Monitor website risk levels.
- Review generated alerts.
- Acknowledge investigation alerts.
- Access investigation history and evidence.

---

## 3. Technology Stack

| Component | Technologies |
|---|---|
| Frontend | React 18, Vite, Tailwind CSS |
| UI Components | Lucide React, Recharts, React Flow |
| Backend | Python 3.13, FastAPI, Uvicorn |
| Browser Inspection | Playwright, Chromium |
| Text Analysis | BeautifulSoup4, Scikit-learn |
| Similarity Detection | TF-IDF, Cosine Similarity, Jaccard Similarity |
| Visual Analysis | ImageHash, Pillow |
| Network Analysis | NetworkX |
| Technical Intelligence | dnspython, TLS certificate inspection |
| Authentication | JWT, bcrypt |
| Database | MySQL 8.0, SQLAlchemy |
| Report Generation | ReportLab |
| API Validation | Pydantic |

---

## 4. System Architecture

```text
                    CYBERSENTRY
                         |
             Officer Authentication
                         |
                 Investigation UI
                         |
                  FastAPI Backend
                         |
              Website Investigation
                         |
             Playwright Browser Engine
                         |
             Website Data Extraction
                         |
        +----------------+----------------+
        |                |                |
   Text Analysis    DOM Analysis      Visual Analysis
        |                |                |
        +----------------+----------------+
                         |
                 Identifier Extraction
                         |
              Technical Information
                         |
                  Scam DNA Engine
                         |
               Fingerprint Comparison
                         |
                Weighted Risk Engine
                         |
              Fraud Network Discovery
                         |
                Complaint Correlation
                         |
                Evidence Preservation
                         |
               Investigation Reports
                         |
                   MySQL Database
```

---

## 5. Project Folder Structure

```text
CyberSentry/
│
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
│   │   │
│   │   ├── models/
│   │   ├── routes/
│   │   ├── schemas/
│   │   ├── services/
│   │   │   ├── investigation_service.py
│   │   │   ├── complaint_service.py
│   │   │   ├── evidence_service.py
│   │   │   └── report_service.py
│   │   │
│   │   ├── utils/
│   │   ├── config.py
│   │   ├── database.py
│   │   └── main.py
│   │
│   ├── tests/
│   └── requirements.txt
│
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   ├── hooks/
│   │   ├── layouts/
│   │   ├── pages/
│   │   └── services/
│   │
│   └── package.json
│
├── database/
│   ├── schema.sql
│   └── seed.sql
│
├── sample_websites/
│   ├── invest_example/
│   ├── quick_profit_example/
│   └── secure_return_example/
│
├── screenshots/
├── reports/
├── .env.example
└── README.md
```

---

## 6. Installation Requirements

Before running the project, install:

- Python 3.11 or above
- Node.js 20 or above
- MySQL Server 8.0 or above
- Git
- Playwright Chromium

---

## 7. Database Configuration

### Step 1: Create the database

Start MySQL and execute:

```bash
mysql -u root -p < database/schema.sql
```

### Step 2: Insert demonstration records

```bash
mysql -u root -p < database/seed.sql
```

The seed file contains fictional demonstration websites, complaints, and officer credentials.

### Step 3: Configure environment variables

Copy `.env.example` to `.env` in the project root.

Configure your database connection:

```env
MYSQL_HOST=127.0.0.1
MYSQL_PORT=3306
MYSQL_USER=root
MYSQL_PASSWORD=your_mysql_password
MYSQL_DATABASE=scamtrace_ai

DATABASE_URL=mysql+pymysql://root:your_mysql_password@127.0.0.1:3306/scamtrace_ai
```

Configure a strong, unique JWT secret through `SECRET_KEY`. Never commit your actual `.env` file or production credentials to GitHub.

---

## 8. Running the Backend

Open a terminal:

```bash
cd backend
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Install Playwright Chromium:

```bash
playwright install chromium
```

Start the FastAPI server:

```bash
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Backend API:

`http://127.0.0.1:8000`

API documentation:

`http://127.0.0.1:8000/docs`

---

## 9. Running the Frontend

Open another terminal:

```bash
cd frontend
```

Install dependencies:

```bash
npm install --legacy-peer-deps
```

Start the development server:

```bash
npm run dev
```

Open:

`http://localhost:5173`

---

## 10. Demonstration Login

The project includes a fictional demonstration officer account.

| Field | Demonstration Value |
|---|---|
| Username | `inspector.demo` |
| Password | `TNPolice@2026` |
| Badge Number | `TNCC-DEMO-2026` |

**Note:** These are demonstration credentials only. Replace or disable them before any production deployment.

---

## 11. Demonstration Workflow

The following workflow demonstrates the currently implemented features.

1. **Officer Login:** Sign in using the demonstration account.
2. **Website Investigation:** Select the three fictional demonstration websites.
3. **Website Inspection:** Start the investigation to inspect the sample websites.
4. **Scam DNA Generation:** Generate fingerprints using the six analysis categories.
5. **Website Comparison:** Compare fingerprints and examine matching indicators.
6. **Fraud Network:** Visualise connections between websites and shared identifiers.
7. **Complaint Correlation:** Identify matching indicators in fictional complaint records.
8. **Risk Assessment:** Review risk scores, risk levels, and contributing factors.
9. **Alerts:** Review and acknowledge generated alerts.
10. **Evidence Vault:** Examine preserved artifacts and verify SHA-256 hashes.
11. **Investigation Reports:** Add officer notes and download PDF investigation reports.

---

## 12. How Scam DNA Works

CyberSentry uses six weighted characteristics to generate a digital fingerprint for each investigated website.

| Category | Weight | Implementation |
|---|---:|---|
| Text Similarity | 25% | BeautifulSoup extracts webpage text. TF-IDF and cosine similarity compare textual content and keywords. |
| HTML Structure | 20% | Compares HTML tag distributions, DOM relationships, headings, and form structures. |
| Visual Appearance | 20% | Playwright captures screenshots. ImageHash calculates perceptual and difference hashes. |
| Payment Details | 20% | Extracts UPI identifiers and merchant/payment references and compares shared identifiers. |
| Contact Details | 10% | Extracts and normalises phone numbers and email addresses. |
| Technical Details | 5% | Collects available DNS A/NS records and TLS certificate information. |

### Similarity Formula

```text
Overall Similarity =

(Text Similarity × 0.25) +
(Structure Similarity × 0.20) +
(Visual Similarity × 0.20) +
(Payment Similarity × 0.20) +
(Contact Similarity × 0.10) +
(Technical Similarity × 0.05)
```

The system also tracks evidence coverage so that unavailable technical information is not incorrectly presented as a confirmed match.

---

## 13. Current Implementation Status

The following table distinguishes implemented functionality from future development.

| Feature | Current Status |
|---|---|
| Officer authentication | Implemented |
| Website URL investigation | Implemented |
| Read-only Playwright inspection | Implemented |
| Website screenshot capture | Implemented |
| Text extraction and similarity | Implemented |
| HTML structure comparison | Implemented |
| Visual similarity detection | Implemented |
| Payment identifier extraction | Partially implemented |
| Contact identifier extraction | Implemented |
| DNS and TLS inspection | Partially implemented |
| Six-category Scam DNA | Implemented |
| Pairwise website comparison | Implemented |
| Explainable weighted risk scoring | Implemented |
| Fraud network visualisation | Implemented |
| Demonstration complaint correlation | Implemented |
| SHA-256 evidence verification | Implemented |
| PDF investigation reports | Implemented |
| Automated NCRP XLSX/CSV ingestion | Planned |
| Social media handle extraction | Planned |
| Contextual local LLM analysis | Planned |
| External blacklist intelligence | Planned |
| Advanced domain and hosting intelligence | Planned |
| Dedicated payment risk analysis | Planned |
| Human classification verification | Planned |
| Section 79(3)(b) draft notice generation | Planned |
| Periodic website monitoring | Planned |
| CSV/XLSX investigation exports | Planned |

---

## 14. Future Enhancements

The following enhancements are planned to extend CyberSentry towards the complete hackathon problem statement.

### 14.1 NCRP Complaint Ingestion
- Upload daily NCRP XLSX/CSV complaint files.
- Extract digital indicators from complaint narratives and suspect information.
- Identify repeated domains, URLs, social handles, emails, phone numbers, and payment identifiers.

### 14.2 Contextual AI-Based Analysis
- Integrate a locally hosted language model.
- Analyse complaint narratives and website content.
- Identify suspicious patterns using contextual information.
- Recommend website and fraud classifications with supporting evidence.

### 14.3 Domain and Blacklist Intelligence
- Integrate authorised threat-intelligence sources.
- Identify previously reported or blacklisted domains.
- Retrieve domain registration information.
- Analyse DNS, hosting, ASN, SSL, and historical infrastructure information.

### 14.4 Advanced Payment Analysis
- Identify payment methods and publicly visible payment identifiers.
- Detect suspicious payment patterns.
- Analyse payment-domain mismatches.
- Generate separate payment-risk assessments.

### 14.5 Human Verification
- Allow officers to approve or reject AI classifications.
- Modify suggested fraud categories.
- Confirm individual red flags.
- Add reviewer remarks and supporting evidence.

### 14.6 Investigation Notice Generation
- Generate draft Section 79(3)(b) notices.
- Include verified classifications and supporting evidence.
- Export draft notices in DOCX and PDF formats for authorised review.

### 14.7 Periodic Monitoring
- Monitor changes in DNS, hosting, SSL certificates, website content, and payment identifiers.
- Maintain historical investigation records.
- Generate alerts when relevant changes are detected.

---

## 15. Limitations and Responsible Use

- **Synthetic demonstration websites:** The three included sample websites use fictional local HTML fixtures. They are intended for repeatable testing and do not represent confirmed fraudulent websites.
- **Fictional complaints:** Seeded complaint records are demonstration data and are not actual NCRP records.
- **Read-only inspection:** Website inspection is designed to avoid submitting forms, making payments, or interacting with suspicious services.
- **JavaScript restrictions:** JavaScript execution is disabled during inspection. Some dynamic websites may therefore produce incomplete results.
- **Technical data availability:** DNS and TLS information may be unavailable for synthetic or inaccessible websites.
- **Risk interpretation:** Risk scores and similarity values are investigative indicators, not calibrated probabilities of criminal activity.
- **Evidence integrity:** SHA-256 verifies whether an artifact matches its recorded hash. It does not independently establish the authenticity of the original website or evidence collection process.
- **External intelligence:** Automated blacklist integrations and NCRP ingestion are not currently implemented.
- **Human supervision:** Investigation findings require authorised human examination before enforcement or legal action.

CyberSentry is a hackathon prototype and is not intended to independently make legal, enforcement, or blocking decisions.

---

## 16. Testing

The backend includes an end-to-end demonstration workflow test.

Test file:

`backend/tests/test_e2e_workflow.py`

The test suite covers:

- URL safety validation.
- Officer authentication.
- Sample website investigation.
- Scam DNA fingerprint generation.
- Pairwise website comparison.
- Fraud network generation.
- Complaint correlation.
- Alert creation.
- Evidence hash verification.
- Dashboard statistics.
- PDF report generation.

Run the test suite from the backend directory:

```bash
python -m unittest discover -s tests -v
```

The tests use an isolated SQLite database and synthetic sample data.

---

## 17. Project Objective

CyberSentry aims to support cyber patrolling and digital intelligence by transforming website inspection and digital indicator correlation into a structured investigation workflow.

Its Scam DNA fingerprinting and fraud network analysis provide an additional way to discover potentially connected suspicious websites, helping investigators identify patterns that may not be apparent from examining individual URLs.

**CyberSentry – Detect Connections. Discover Campaigns. Protect Citizens.**
