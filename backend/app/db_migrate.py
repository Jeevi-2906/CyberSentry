from datetime import date
from sqlalchemy import inspect, text
from sqlalchemy.orm import Session
from app.database import Base, engine, SessionLocal
from app.models import (
    Officer,
    Website,
    Complaint,
    BlacklistRecord,
    ExtractedIdentifier,
)
from app.utils.auth import hash_password
from app.utils.logging_config import logger


# Safe Non-Destructive Column Additions for Existing MySQL/SQLite Tables
COLUMN_MIGRATIONS = {
    "officers": [
        ("role_code", "VARCHAR(32) NOT NULL DEFAULT 'investigator'"),
        ("permissions_json", "JSON NULL"),
        ("is_active", "TINYINT(1) NOT NULL DEFAULT 1"),
        ("updated_at", "DATETIME NULL"),
    ],
    "websites": [
        ("intelligence_status", "VARCHAR(40) NOT NULL DEFAULT 'New'"),
        ("is_benign_whitelisted", "TINYINT(1) NOT NULL DEFAULT 0"),
        ("monitoring_enabled", "TINYINT(1) NOT NULL DEFAULT 0"),
        ("updated_at", "DATETIME NULL"),
    ],
    "complaints": [
        ("import_id", "INT NULL"),
        ("crime_additional_info", "TEXT NULL"),
        ("suspect_details", "TEXT NULL"),
        ("raw_row_json", "JSON NULL"),
        ("intelligence_status", "VARCHAR(40) NOT NULL DEFAULT 'Previously Reported'"),
        ("source_type", "VARCHAR(30) NOT NULL DEFAULT 'demo_seed'"),
        ("updated_at", "DATETIME NULL"),
    ],
    "investigations": [
        ("original_url", "VARCHAR(512) NULL"),
        ("final_url", "VARCHAR(512) NULL"),
        ("redirect_history_json", "JSON NULL"),
        ("http_status", "INT NULL"),
        ("page_title", "VARCHAR(255) NULL"),
        ("inspection_status", "VARCHAR(60) NOT NULL DEFAULT 'completed'"),
        ("failure_reason", "TEXT NULL"),
        ("forms_analysis_json", "JSON NULL"),
        ("total_criteria_count", "INT NOT NULL DEFAULT 0"),
        ("red_flag_count", "INT NOT NULL DEFAULT 0"),
        ("red_flag_percentage", "DECIMAL(5,2) NOT NULL DEFAULT 0.00"),
        ("evidence_coverage_pct", "DECIMAL(5,2) NOT NULL DEFAULT 0.00"),
        ("scoring_version", "VARCHAR(24) NOT NULL DEFAULT 'v2.0'"),
        ("updated_at", "DATETIME NULL"),
    ],
    "extracted_identifiers": [
        ("complaint_id", "INT NULL"),
        ("normalized_value", "VARCHAR(255) NULL"),
        ("extraction_method", "VARCHAR(30) NOT NULL DEFAULT 'regex'"),
        ("confidence", "DECIMAL(4,2) NOT NULL DEFAULT 0.90"),
        ("source_type", "VARCHAR(30) NOT NULL DEFAULT 'website'"),
        ("source_ref", "VARCHAR(80) NULL"),
    ],
    "fraud_campaigns": [
        ("cluster_key", "VARCHAR(64) NULL"),
    ],
    "campaign_relationships": [
        ("confidence", "VARCHAR(40) NOT NULL DEFAULT 'Deterministic Match'"),
        ("source_name", "VARCHAR(80) NOT NULL DEFAULT 'CyberSentry Engine'"),
    ],
    "alerts": [
        ("alert_category", "VARCHAR(40) NOT NULL DEFAULT 'similarity'"),
    ],
}


def run_safe_migrations() -> None:
    """Create missing tables and safely add new columns without deleting existing rows."""
    Base.metadata.create_all(bind=engine)
    inspector = inspect(engine)
    is_sqlite = engine.dialect.name == "sqlite"

    with engine.begin() as conn:
        for table_name, columns in COLUMN_MIGRATIONS.items():
            if not inspector.has_table(table_name):
                continue
            existing = {col["name"] for col in inspector.get_columns(table_name)}
            for col_name, col_def in columns:
                if col_name not in existing:
                    sqlite_def = col_def.replace("JSON NULL", "TEXT NULL").replace("TINYINT(1)", "BOOLEAN").replace("DECIMAL(5,2)", "NUMERIC").replace("DECIMAL(4,2)", "NUMERIC")
                    ddl = f"ALTER TABLE {table_name} ADD COLUMN {col_name} {sqlite_def if is_sqlite else col_def}"
                    conn.execute(text(ddl))
                    logger.info("Migrated %s.%s", table_name, col_name)

        # Allow nullable website_id / investigation_id in extracted_identifiers on MySQL for complaint-only extraction
        if not is_sqlite and inspector.has_table("extracted_identifiers"):
            try:
                conn.execute(text("ALTER TABLE extracted_identifiers MODIFY COLUMN website_id INT NULL"))
                conn.execute(text("ALTER TABLE extracted_identifiers MODIFY COLUMN investigation_id INT NULL"))
            except Exception:
                pass
        if not is_sqlite and inspector.has_table("alerts"):
            try:
                conn.execute(text("ALTER TABLE alerts MODIFY COLUMN investigation_id INT NULL"))
            except Exception:
                pass


def seed_demo_dataset(db: Session) -> None:
    """Idempotent fictional demonstration dataset (18 complaints, 12 domains, 6 blacklist entries, 3 RBAC officers)."""
    demo_officers = [
        {
            "username": "inspector.demo",
            "full_name": "Inspector Aravind Kumar (Demo)",
            "badge_number": "TNCC-DEMO-2026",
            "role": "Cyber Patrolling Officer",
            "role_code": "investigator",
            "permissions_json": ["scan", "ingest", "verify", "draft_notice", "monitor", "export"],
        },
        {
            "username": "supervisor.demo",
            "full_name": "DSP Kavitha Raman (Demo Supervisor)",
            "badge_number": "TNCC-SUP-2026",
            "role": "Cyber Wing Supervisor",
            "role_code": "supervisor",
            "permissions_json": ["scan", "ingest", "verify", "approve_notice", "draft_notice", "monitor", "export", "admin"],
        },
        {
            "username": "analyst.demo",
            "full_name": "Analyst Vikram S (Demo Read-Only)",
            "badge_number": "TNCC-ANL-2026",
            "role": "Intelligence Analyst",
            "role_code": "analyst",
            "permissions_json": ["view", "export"],
        },
    ]

    default_pw_hash = hash_password("TNPolice@2026")
    for off in demo_officers:
        existing_off = db.query(Officer).filter(Officer.username == off["username"]).first()
        if not existing_off:
            db.add(Officer(
                username=off["username"],
                full_name=off["full_name"],
                badge_number=off["badge_number"],
                role=off["role"],
                role_code=off["role_code"],
                department="TN Cyber Crime Wing - Demo Unit",
                permissions_json=off["permissions_json"],
                password_hash=default_pw_hash,
                is_demo=True,
            ))
        else:
            existing_off.role_code = off["role_code"]
            existing_off.permissions_json = off["permissions_json"]

    demo_websites = [
        ("invest-example.in", "https://invest-example.in", "Apex Sovereign Capital", "Fake investment/trading website", True, "Previously Reported", False),
        ("quick-profit-example.in", "https://quick-profit-example.in", "Rapid Yield Trade", "Fake investment/trading website", True, "Previously Reported", False),
        ("secure-return-example.in", "https://secure-return-example.in", "Shield Return Partners", "Fake investment/trading website", True, "Previously Reported", False),
        ("tngov-relief-verify-example.in", "https://tngov-relief-verify-example.in", "State Citizen Relief Desk (Synthetic)", "Fake government website", True, "Blacklisted", False),
        ("invest-examp1e.in", "https://invest-examp1e.in", "Apex Sovereign Desk (Look-alike)", "Cryptocurrency/virtual-asset scam website", True, "Suspected", False),
        ("chennai-library-benign-example.in", "https://chennai-library-benign-example.in", "Chennai Public Digital Library", "Benign/legitimate", True, "Whitelisted/Benign", True),
        ("bonus-vault-example.in", "https://bonus-vault-example.in", "Bonus Vault Task Portal", "Scam/fraud landing page", False, "Previously Reported", False),
        ("instant-loan-demo-example.in", "https://instant-loan-demo-example.in", "FastRupee Demo Loan", "Fake loan website", False, "Previously Reported", False),
        ("sbi-kyc-update-example.in", "https://sbi-kyc-update-example.in", "KYC Alert Portal Demo", "Fake banking/financial website", False, "Blacklisted", False),
        ("tn-job-board-example.in", "https://tn-job-board-example.in", "Metro Recruitment Desk Demo", "Fake job/recruitment website", False, "Previously Reported", False),
        ("pay-collect-example.in", "https://pay-collect-example.in", "External Fee Collector Demo", "Fraudulent payment website", False, "Reported", False),
        ("unseen-portal-example.in", "https://unseen-portal-example.in", "Unmatched Portal Demo", "Suspicious – category undetermined", False, "Unknown", False),
    ]

    for domain, url, name, cat, is_sample, intel_status, is_benign in demo_websites:
        w = db.query(Website).filter(Website.domain == domain).first()
        if not w:
            db.add(Website(
                domain=domain,
                url=url,
                website_name=name,
                category=cat,
                is_sample=is_sample,
                intelligence_status=intel_status,
                is_benign_whitelisted=is_benign,
                status="pending",
            ))

    demo_complaints = [
        ("CMP-2026-1001", "https://invest-example.in", "invest-example.in", "+919800011223", "wealthdesk.demo@okaxis", "support@invest-example.in", "Fake investment/trading website", "Chennai Cyber Cell", 45000.0, "Fictional demo: Assured 7.2% daily return scheme via wealthdesk.demo@okaxis and MERCHANT-DEMO-9901.", "Telegram @apex_desk_demo", date(2026, 12, 10), "Under Investigation"),
        ("CMP-2026-1002", "https://quick-profit-example.in", "quick-profit-example.in", "+919800044556", "wealthdesk.demo@okaxis", "care@quick-profit-example.in", "Fake investment/trading website", "Coimbatore Cyber Cell", 25000.0, "Fictional demo: Turbo Pool deposit via wealthdesk.demo@okaxis; withdrawal blocked.", "WhatsApp +919800044556", date(2026, 12, 14), "Open"),
        ("CMP-2026-1003", "https://secure-return-example.in", "secure-return-example.in", "+919800011223", "shielddesk.demo@okaxis", "help@secure-return-example.in", "Fake investment/trading website", "Madurai Cyber Cell", 30000.0, "Fictional demo: Premier Shield Tier deposit using MERCHANT-DEMO-9901 and phone +919800011223.", "Phone +919800011223", date(2026, 12, 18), "Open"),
        ("CMP-2026-1004", "https://quick-profit-example.in", "quick-profit-example.in", "+919800044556", "rapidpay.demo@ybl", "care@quick-profit-example.in", "Fraudulent payment website", "Tiruchirappalli Cyber Cell", 15000.0, "Fictional demo: Backup UPI rapidpay.demo@ybl and Telegram @rapidyield_desk requested extra UTR fee.", "Telegram @rapidyield_desk", date(2026, 12, 20), "Open"),
        ("CMP-2026-1005", "https://bonus-vault-example.in", "bonus-vault-example.in", "+919800077889", "vaultdesk.demo@icici", "desk@bonus-vault-example.in", "Scam/fraud landing page", "Salem Cyber Cell", 12000.0, "Fictional demo: Task completion bonus trap asking Rs. 12,000 advance.", "Instagram @bonus_vault_demo", date(2026, 12, 5), "Reviewed"),
        ("CMP-2026-1006", "https://tngov-relief-verify-example.in", "tngov-relief-verify-example.in", "+919800055667", "rajesh.kumar99@ybl", "verify@tngov-relief-verify-example.in", "Fake government website", "Chennai Cyber Cell", 999.0, "Fictional demo: Fake state relief portal collecting Rs. 999 fee on personal UPI rajesh.kumar99@ybl.", "Telegram @tnrelief_help", date(2026, 12, 19), "Open"),
        ("CMP-2026-1007", "https://tngov-relief-verify-example.in", "tngov-relief-verify-example.in", "+919800055667", "rajesh.kumar99@ybl", "verify@tngov-relief-verify-example.in", "Fake government website", "Erode Cyber Cell", 1998.0, "Fictional demo: Duplicate relief verification scam linking https://pay-collect-example.in/fee.", "WhatsApp https://wa.me/919800055667", date(2026, 12, 21), "Open"),
        ("CMP-2026-1008", "https://invest-examp1e.in", "invest-examp1e.in", "+919800011223", "wealthdesk.demo@okaxis", None, "Cryptocurrency/virtual-asset scam website", "Tirunelveli Cyber Cell", 62000.0, "Fictional demo: Look-alike domain invest-examp1e.in requesting USDT to 0x742d35Cc6634C0532925a3b844Bc454e4438f44e.", "Instagram @apex_wealth_official", date(2026, 12, 22), "Open"),
        ("CMP-2026-1009", "https://sbi-kyc-update-example.in", "sbi-kyc-update-example.in", "+919800033445", "kycverify.demo@okhdfcbank", "alert@sbi-kyc-update-example.in", "Fake banking/financial website", "Vellore Cyber Cell", 48500.0, "Fictional demo: SMS link to sbi-kyc-update-example.in capturing OTP and net banking credentials.", "Facebook fb.com/kychelp.demo", date(2026, 12, 15), "Under Investigation"),
        ("CMP-2026-1010", "https://instant-loan-demo-example.in", "instant-loan-demo-example.in", "+919800066778", "fastrupee.demo@paytm", "support@instant-loan-demo-example.in", "Fake loan website", "Thanjavur Cyber Cell", 7500.0, "Fictional demo: Charged Rs. 7,500 processing fee before blocking applicant.", "WhatsApp +919800066778", date(2026, 12, 16), "Open"),
        ("CMP-2026-1011", "https://tn-job-board-example.in", "tn-job-board-example.in", "+919800088990", "hrdesk.demo@okaxis", "jobs@tn-job-board-example.in", "Fake job/recruitment website", "Tiruppur Cyber Cell", 5000.0, "Fictional demo: Fake metro recruitment portal collecting registration fees.", "Telegram @metro_jobs_demo", date(2026, 12, 17), "Open"),
        ("CMP-2026-1012", "https://invest-example.in", "invest-example.in", "+919800011223", "wealthdesk.demo@okaxis", "support@invest-example.in", "Fake investment/trading website", "Chengalpattu Cyber Cell", 80000.0, "Fictional demo: Second victim reporting Apex Sovereign Capital VIP Platinum tier.", "Phone +919800011223", date(2026, 12, 23), "Open"),
        ("CMP-2026-1013", "https://secure-return-example.in", "secure-return-example.in", "+919800011223", "shielddesk.demo@okaxis", "help@secure-return-example.in", "Fake investment/trading website", "Kanchipuram Cyber Cell", 35000.0, "Fictional demo: Victim instructed to pay Shield Return Partners via MERCHANT-DEMO-9901.", "Telegram @shield_return_vip", date(2026, 12, 24), "Open"),
        ("CMP-2026-1014", "https://pay-collect-example.in", "pay-collect-example.in", "+919800055667", "rajesh.kumar99@ybl", None, "Fraudulent payment website", "Dindigul Cyber Cell", 2500.0, "Fictional demo: External payment gateway redirect from fake relief portal.", "Payment link pay-collect-example.in/fee", date(2026, 12, 22), "Open"),
        ("CMP-2026-1015", "https://quick-profit-example.in", "quick-profit-example.in", "+919800044556", "wealthdesk.demo@okaxis", "care@quick-profit-example.in", "Fake investment/trading website", "Thoothukudi Cyber Cell", 55000.0, "Fictional demo: Complainant transferred Rs. 55,000 via UPI wealthdesk.demo@okaxis.", "Instagram @rapid_yield_demo", date(2026, 12, 24), "Open"),
        ("CMP-2026-1016", "https://unseen-portal-example.in", "unseen-portal-example.in", "+919800099111", None, "info@unseen-portal-example.in", "Other cyber-fraud website", "Namakkal Cyber Cell", 4000.0, "Fictional demo: Isolated complaint for unmatched/unknown domain case.", "Unknown caller", date(2026, 12, 25), "Open"),
    ]

    for (code, url, dom, phone, upi, email, cat, dist, amt, add_info, susp, cdate, status) in demo_complaints:
        if not db.query(Complaint).filter(Complaint.complaint_code == code).first():
            c_row = Complaint(
                complaint_code=code,
                website_url=url,
                reported_domain=dom,
                reported_phone=phone,
                reported_upi=upi,
                reported_email=email,
                complaint_category=cat,
                complainant_district=dist,
                amount_reported_inr=amt,
                crime_additional_info=add_info,
                suspect_details=susp,
                description=add_info,
                source_type="demo_seed",
                complaint_date=cdate,
                investigation_status=status,
            )
            db.add(c_row)
            db.flush()
            # Seed extracted indicators for complaint correlation
            for itype, ival in [("domain", dom), ("upi", upi), ("phone", phone), ("email", email)]:
                if ival:
                    db.add(ExtractedIdentifier(
                        complaint_id=c_row.id,
                        identifier_type=itype,
                        identifier_value=ival,
                        normalized_value=ival.lower(),
                        extraction_method="seed_structured",
                        confidence=1.0,
                        source_type="complaint",
                        source_ref=code,
                        context_snippet=add_info[:200],
                    ))

    demo_blacklists = [
        ("domain", "tngov-relief-verify-example.in", "Confirmed Blacklisted", "TN Cyber Wing Demo Blacklist", "High (Demo)", True, "Confirmed fake government relief impersonation fixture.", "Notice drafted & domain blocked in demo registry"),
        ("domain", "sbi-kyc-update-example.in", "Confirmed Blacklisted", "Banking Phishing Demo Feed", "High (Demo)", True, "Credential-harvesting fake banking KYC portal fixture.", "Escalated to CERT-Demo"),
        ("upi", "wealthdesk.demo@okaxis", "Reported", "NCRP Fictional UPI Watchlist", "Medium (Demo)", True, "Repeatedly reported across multiple assured-return investment complaints.", "Bank nodal alert raised (demo)"),
        ("upi", "rajesh.kumar99@ybl", "Confirmed Blacklisted", "NCRP Fictional UPI Watchlist", "High (Demo)", True, "Personal UPI handle impersonating state relief portal.", "Account freeze requested (demo)"),
        ("phone", "+919800011223", "Suspected", "Cyber Patrolling Demo Registry", "Medium (Demo)", True, "Shared contact number across invest-example.in, secure-return-example.in, and invest-examp1e.in.", "Under monitoring"),
        ("domain", "pay-collect-example.in", "Reported", "Payment Abuse Demo Feed", "Medium (Demo)", True, "Unrelated external payment link used by fake government relief page.", "Under review"),
    ]

    for itype, ival, status, src, rel, is_demo, reason, prev in demo_blacklists:
        exists = db.query(BlacklistRecord).filter(
            BlacklistRecord.indicator_type == itype,
            BlacklistRecord.indicator_value == ival,
        ).first()
        if not exists:
            db.add(BlacklistRecord(
                indicator_type=itype,
                indicator_value=ival,
                status=status,
                source_name=src,
                source_reliability=rel,
                is_demo_record=is_demo,
                reason=reason,
                previous_action=prev,
            ))

    db.commit()


def ensure_db_ready() -> None:
    run_safe_migrations()
    db = SessionLocal()
    try:
        seed_demo_dataset(db)
    finally:
        db.close()
