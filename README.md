# ScamTrace AI — AI-Based Cyber Patrolling and Digital Intelligence

**Tagline:** *Detect Connections. Discover Campaigns. Protect Citizens.*  
**Event:** TN Police Hackathon 2026 — AI-Based Cyber Patrolling and Digital Intelligence

---

## 1. What the Project Does

ScamTrace AI is an end-to-end cyber investigation platform that inspects suspicious websites in a read-only isolated browser sandbox, generates a six-category **Scam DNA** digital fingerprint for each domain, computes explainable pairwise similarity scores, discovers linked **Fraud Campaigns** using graph clustering, correlates extracted indicators with citizen complaint records, verifies evidence integrity via **SHA-256** hashing, and exports **ReportLab PDF** investigation reports.

> **Important Investigative Principle:** Digital fingerprint similarity, cluster links, and cryptographic hashes are investigative leads for authorised human review. They do **not** prove common ownership, website authenticity, or criminal activity.

---

## 2. Technologies Used

- **Frontend:** React 18, Vite, Tailwind CSS, Lucide React, Recharts, React Flow
- **Backend:** Python 3.13, FastAPI, Uvicorn, BeautifulSoup4, Playwright (Chromium headless read-only), Scikit-learn (TF-IDF + cosine similarity), ImageHash & Pillow, NetworkX, ReportLab, dnspython, PyJWT, bcrypt
- **Database:** MySQL 8.0, SQLAlchemy ORM, Pydantic v2

---

## 3. Architecture

```text
scamtrace-ai/
├── backend/
│   ├── app/
│   │   ├── algorithms/       # Inspector (SSRF guard), Text, Structure, Visual, Identifiers, Technical, DNA Engine, Risk, NetworkX
│   │   ├── models/           # SQLAlchemy ORM models (11 MySQL tables)
│   │   ├── routes/           # FastAPI REST endpoints
│   │   ├── schemas/          # Pydantic request/response schemas
│   │   ├── services/         # Investigation orchestrator, Complaint correlation, SHA-256 Evidence, ReportLab PDF
│   │   ├── utils/            # JWT auth & logging
│   │   ├── config.py
│   │   ├── database.py
│   │   └── main.py
│   ├── tests/                # End-to-end verification suite
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/       # RiskBadge, StatCard, DisclaimerBanner
│   │   ├── hooks/            # Auth context
│   │   ├── layouts/          # 10-item Cyber Console sidebar
│   │   ├── pages/            # Dashboard, Investigation, Scam DNA, Comparison, Network, Complaints, Alerts, Evidence, Reports, Settings
│   │   └── services/         # REST API client
│   └── package.json
├── sample_websites/          # 3 locally hosted synthetic HTML investigation fixtures
├── database/
│   ├── schema.sql            # 11-table MySQL schema
│   └── seed.sql              # Demo officer, sample websites, fictional complaints
├── screenshots/              # Isolated Playwright viewport captures
├── reports/                  # Generated ReportLab PDF reports
└── .env.example
```

---

## 4. Installation Requirements

- Python 3.11+ (tested on Python 3.13)
- Node.js 20+ and npm
- MySQL Server 8.0+
- Playwright Chromium browser binary (`playwright install chromium`)

---

## 5. MySQL Configuration

1. Start MySQL 8.0 service.
2. Create the database, schema, and demonstration seed data:
   ```sql
   mysql -u root -p < database/schema.sql
   mysql -u root -p < database/seed.sql
   ```
3. Copy `.env.example` to `.env` in the project root and set your MySQL password:
   ```env
   MYSQL_HOST=127.0.0.1
   MYSQL_PORT=3306
   MYSQL_USER=root
   MYSQL_PASSWORD=your_mysql_password
   MYSQL_DATABASE=scamtrace_ai
   DATABASE_URL=mysql+pymysql://root:your_mysql_password@127.0.0.1:3306/scamtrace_ai
   ```

---

## 6. Environment Variables

| Variable | Purpose | Default |
|---|---|---|
| `SECRET_KEY` | JWT signing key | Demo secret |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Officer session TTL | `480` |
| `DATABASE_URL` | SQLAlchemy MySQL connection string | Built from `MYSQL_*` vars |
| `CORS_ORIGINS` | Allowed frontend origins | `http://localhost:5173,http://127.0.0.1:5173` |
| `SCAN_TIMEOUT_SECONDS` | Playwright page timeout | `10` |
| `MAX_HTML_BYTES` | Maximum HTML inspection cap | `2097152` |
| `ENABLE_EXTERNAL_LIVE_SCAN` | Allow public-IP live scans | `true` |

---

## 7. How to Start the Backend

```powershell
cd backend
pip install -r requirements.txt
playwright install chromium
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

API docs are available at `http://127.0.0.1:8000/docs`.

---

## 8. How to Start the Frontend

```powershell
cd frontend
npm install --legacy-peer-deps
npm run dev
```

Open `http://localhost:5173` in your browser.

---

## 9. Demo Login Credentials (Demonstration Account)

- **Username:** `inspector.demo`
- **Password:** `TNPolice@2026`
- **Badge:** `TNCC-DEMO-2026` *(Clearly labeled as a demonstration account in the UI)*

---

## 10. Complete Demonstration Workflow

1. **Login** using `inspector.demo` / `TNPolice@2026` (or click **Use Demo Credentials**).
2. Open **Website Investigation** from the sidebar.
3. Ensure all three fictional sample websites (`invest-example.in`, `quick-profit-example.in`, `secure-return-example.in`) are selected.
4. Click **Scan Websites**.
5. The backend inspects the synthetic fixtures in isolated read-only Playwright contexts, generates 6-category Scam DNA fingerprints, computes pairwise similarities, updates risk scores, discovers the NetworkX campaign cluster, creates alerts, and stores SHA-256 evidence records.
6. Open **Scam DNA Analysis** to inspect text keywords, DOM structure, screenshots + pHash/dHash, UPI/merchant identifiers, contact details, and technical availability.
7. Open **Website Comparison** to view weighted factor scores and the *"Why were these websites connected?"* explanation.
8. Open **Fraud Network** to explore the interactive React Flow graph and campaign clusters.
9. Open **Complaint Correlation** to view *"Related complaint identified"* matches against fictional citizen complaints.
10. Open **Alerts** to review and acknowledge high-risk similarity findings.
11. Open **Evidence Vault** and click **Verify SHA-256** to recompute and validate artifact integrity hashes.
12. Open **Investigation Reports** and click **Download PDF Report** to export the ReportLab investigation report.

---

## 11. How Each Scam DNA Algorithm Works

| Category | Weight | Method |
|---|---|---|
| **Text Similarity** | 25% | BeautifulSoup strips `<script>/<style>` tags; Scikit-learn `TfidfVectorizer` (unigrams + bigrams) computes cosine similarity and matching phrases/keywords. |
| **HTML Structure** | 20% | Compares normalized structural tag frequency vectors (cosine similarity), parent-child DOM bigram overlap (Jaccard), and heading/form counts without submitting forms. |
| **Visual Appearance** | 20% | Captures 1280×800 read-only screenshots via Playwright; computes 64-bit `pHash` and `dHash` using `ImageHash` & `Pillow` and scores normalized Hamming distance. |
| **Payment Details** | 20% | Extracts UPI handles and merchant/payment references via regex and computes weighted Jaccard overlap. |
| **Contact Details** | 10% | Normalizes Indian/international phone numbers and email addresses and computes Jaccard overlap. |
| **Technical Details** | 5% | Safe `dnspython` A/NS lookup and TLS certificate issuer inspection for public domains; explicitly marked **Unavailable** (scored 0%, never fabricated) on synthetic fixtures. |

**Overall Weighted Formula:**  
`Overall = (Text × 0.25) + (Structure × 0.20) + (Visual × 0.20) + (Payment × 0.20) + (Contact × 0.10) + (Technical × 0.05)`  
Missing factors are never treated as confirmed matches; `evidence_coverage` reports the percentage of weighted factors available.

---

## 12. Project Limitations

- **Investigative Leads Only:** High similarity scores and shared graph nodes indicate structural or content reuse, not legal proof of common ownership or criminal guilt.
- **Dynamic Client-Side Sites:** JavaScript execution is disabled in Playwright for safety (`java_script_enabled=False`); heavily SPA-rendered external sites may yield partial text/DOM visibility.
- **Synthetic Sample Fixtures:** The three demonstration domains (`invest-example.in`, `quick-profit-example.in`, `secure-return-example.in`) are local fictional fixtures and intentionally report live DNS/TLS technical data as unavailable.
- **Demo Dataset Scope:** Citizen complaints and officer credentials in `seed.sql` are strictly fictional hackathon demonstration records.
