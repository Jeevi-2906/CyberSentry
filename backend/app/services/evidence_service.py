import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
import uuid
from sqlalchemy.orm import Session
from app.config import settings
from app.models import EvidenceRecord, EvidenceVerification, Officer


def compute_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def store_evidence_record(
    db: Session,
    investigation_id: int,
    website_id: int,
    artifact_type: str,
    payload: dict,
    source_info: str,
    artifact_path: str | None = None,
) -> EvidenceRecord:
    """Requirement (n): Persist tamper-evident artifact payload with canonical SHA-256 hash."""
    canonical_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest = compute_sha256_text(canonical_json)
    code = f"EVD-{uuid.uuid4().hex[:8].upper()}"

    record = EvidenceRecord(
        evidence_code=code,
        investigation_id=investigation_id,
        website_id=website_id,
        artifact_type=artifact_type,
        artifact_path=artifact_path,
        artifact_payload_json=canonical_json,
        sha256_hash=digest,
        source_info=source_info,
        collected_at=datetime.now(timezone.utc).replace(tzinfo=None),
        verification_status="recorded",
    )
    db.add(record)
    db.flush()
    return record


def verify_evidence_record(db: Session, record: EvidenceRecord, officer: Officer | None = None) -> dict:
    """Recompute SHA-256 hash against stored artifact payload & screenshot file, recording audit trail."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    payload_ok = False
    file_ok = True

    if record.artifact_payload_json:
        recomputed = compute_sha256_text(record.artifact_payload_json)
        payload_ok = recomputed == record.sha256_hash

        if record.artifact_path:
            screenshot_file: Path = settings.screenshots_dir / record.artifact_path
            if not screenshot_file.exists():
                file_ok = False
            else:
                try:
                    parsed = json.loads(record.artifact_payload_json)
                    expected_img_hash = parsed.get("screenshot_sha256")
                    if expected_img_hash:
                        actual_img_hash = compute_sha256_bytes(screenshot_file.read_bytes())
                        file_ok = actual_img_hash == expected_img_hash
                except Exception:
                    file_ok = False
    else:
        recomputed = ""

    if not file_ok:
        status = "artifact_missing_or_modified"
    elif payload_ok:
        status = "verified"
    else:
        status = "hash_mismatch"

    record.last_verified_at = now
    record.verification_status = status

    db.add(EvidenceVerification(
        evidence_id=record.id,
        officer_id=officer.id if officer else None,
        recorded_sha256=record.sha256_hash,
        recomputed_sha256=recomputed,
        verification_status=status,
        notes="Automated SHA-256 integrity verification against stored payload and screenshot file.",
        verified_at=now,
    ))
    db.commit()
    db.refresh(record)

    return {
        "id": record.id,
        "evidence_code": record.evidence_code,
        "recorded_sha256": record.sha256_hash,
        "recomputed_sha256": recomputed,
        "verification_status": status,
        "last_verified_at": record.last_verified_at.isoformat(),
        "integrity_note": (
            "SHA-256 verification confirms file/artifact integrity against the stored hash since collection; "
            "it does not independently prove the authenticity, origin, or ownership of external websites."
        ),
    }
