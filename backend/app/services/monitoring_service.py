import csv
import io
import uuid
from datetime import datetime, timedelta, timezone
import openpyxl
from apscheduler.schedulers.background import BackgroundScheduler
from sqlalchemy.orm import Session
from app.algorithms.inspector import inspect_website
from app.algorithms.payment_intel import analyze_payment_infrastructure
from app.algorithms.technical_inspector import extract_domain_intelligence
from app.algorithms.text_similarity import extract_text_features
from app.config import settings
from app.database import SessionLocal
from app.models import Website, MonitoringTarget, MonitoringHistory, Alert, Officer
from app.services.blacklist_service import run_blacklist_checks
from app.services.evidence_service import compute_sha256_text
from app.utils.logging_config import logger

_scheduler: BackgroundScheduler | None = None


def _build_snapshot(url: str, domain: str, is_sample: bool, db: Session, website_id: int) -> tuple[dict, str | None]:
    """Perform safe passive check and build snapshot for change comparison."""
    try:
        insp = inspect_website(url)
        text_feat = extract_text_features(insp.html)
        dom_intel = extract_domain_intelligence(domain, insp.is_sample)
        pay_intel = analyze_payment_infrastructure(domain, insp.html, text_feat["clean_text"])
        bl = run_blacklist_checks(db, website_id, 0, domain, insp.final_url, dom_intel.get("resolved_ips") or [], [])

        snap = {
            "http_status": insp.http_status,
            "inspection_status": insp.inspection_status,
            "final_url": insp.final_url,
            "content_sha256": compute_sha256_text(text_feat["clean_text"]),
            "a_records": dom_intel.get("a_records") or [],
            "resolved_ips": dom_intel.get("resolved_ips") or [],
            "ssl_issuer": dom_intel.get("ssl_issuer"),
            "upi_ids": pay_intel.get("upi_ids") or [],
            "payment_urls": pay_intel.get("payment_urls") or [],
            "blacklist_status": bl.get("overall_status"),
            "registration_date": dom_intel.get("registration_date"),
        }
        return snap, insp.failure_reason
    except Exception as exc:
        return {"inspection_status": "error"}, str(exc)[:300]


def run_monitoring_check(db: Session, target: MonitoringTarget) -> MonitoringHistory:
    """Requirement (p) & Agent 8: Compare current vs previous passive snapshot and alert on changes."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    site = db.query(Website).filter(Website.id == target.website_id).first()
    prev = target.last_snapshot_json or {}
    curr, err_msg = _build_snapshot(target.url, target.domain, bool(site and site.is_sample), db, target.website_id)

    changes: list[dict] = []
    if prev:
        checks = target.checks_config_json or {}
        field_map = [
            ("dns_changes", "a_records", "DNS A Records Changed"),
            ("ip_changes", "resolved_ips", "Resolved IP Addresses Changed"),
            ("ssl_changes", "ssl_issuer", "SSL/TLS Issuer Changed"),
            ("availability", "http_status", "Website Availability / HTTP Status Changed"),
            ("content_changes", "content_sha256", "Website Visible Content Changed"),
            ("payment_changes", "upi_ids", "Visible Payment UPI IDs Changed"),
            ("redirect_changes", "final_url", "Final Redirect URL Changed"),
            ("blacklist_changes", "blacklist_status", "Blacklist Intelligence Status Changed"),
            ("domain_info_changes", "registration_date", "Domain RDAP Registration Info Changed"),
        ]
        for cfg_key, snap_key, label in field_map:
            if checks.get(cfg_key, True) and prev.get(snap_key) != curr.get(snap_key):
                changes.append({
                    "check": cfg_key,
                    "label": label,
                    "previous": prev.get(snap_key),
                    "current": curr.get(snap_key),
                })

    alert_created = False
    if changes:
        alert_created = True
        summary_txt = "; ".join(c["label"] for c in changes)
        db.add(Alert(
            alert_code=f"ALT-MON-{uuid.uuid4().hex[:5].upper()}",
            website_id=target.website_id,
            alert_category="monitoring_change",
            severity="High",
            title=f"Monitoring Change Detected: {target.domain}",
            description=summary_txt,
        ))

    hist = MonitoringHistory(
        target_id=target.id,
        website_id=target.website_id,
        status="error" if err_msg else ("changed" if changes else "unchanged"),
        changes_detected_json=changes,
        previous_snapshot_json=prev,
        current_snapshot_json=curr,
        alert_generated=alert_created,
        error_message=err_msg,
        checked_at=now,
    )
    db.add(hist)

    target.last_checked_at = now
    target.next_check_at = now + timedelta(minutes=target.frequency_minutes)
    target.last_snapshot_json = curr
    target.last_error = err_msg
    if err_msg:
        target.status = "error"

    db.commit()
    db.refresh(hist)
    return hist


def _scheduled_tick():
    db = SessionLocal()
    try:
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        due = (
            db.query(MonitoringTarget)
            .filter(MonitoringTarget.status == "active")
            .all()
        )
        for t in due:
            if not t.next_check_at or t.next_check_at <= now:
                run_monitoring_check(db, t)
    except Exception as exc:
        logger.error("Monitoring scheduler tick failed: %s", exc)
    finally:
        db.close()


def start_monitoring_scheduler():
    global _scheduler
    if not settings.monitor_scheduler_enabled:
        return
    if _scheduler and _scheduler.running:
        return
    _scheduler = BackgroundScheduler(daemon=True)
    _scheduler.add_job(_scheduled_tick, "interval", minutes=5, id="cybersentry_monitor_tick", replace_existing=True)
    _scheduler.start()
    logger.info("CyberSentry local monitoring scheduler started")


def export_monitoring_csv(db: Session) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["History ID", "Domain", "Status", "Changes Count", "Alert Generated", "Error", "Checked At"])
    rows = db.query(MonitoringHistory).order_by(MonitoringHistory.id.desc()).all()
    sites = {w.id: w.domain for w in db.query(Website).all()}
    for r in rows:
        writer.writerow([
            r.id,
            sites.get(r.website_id, r.website_id),
            r.status,
            len(r.changes_detected_json or []),
            r.alert_generated,
            r.error_message or "",
            r.checked_at.isoformat(),
        ])
    return buf.getvalue()


def export_monitoring_xlsx(db: Session) -> bytes:
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Monitoring_History"
    ws.append(["History ID", "Domain", "Status", "Changes Count", "Alert Generated", "Error", "Checked At"])
    rows = db.query(MonitoringHistory).order_by(MonitoringHistory.id.desc()).all()
    sites = {w.id: w.domain for w in db.query(Website).all()}
    for r in rows:
        ws.append([
            r.id,
            sites.get(r.website_id, r.website_id),
            r.status,
            len(r.changes_detected_json or []),
            bool(r.alert_generated),
            r.error_message or "",
            r.checked_at.isoformat(),
        ])
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()
