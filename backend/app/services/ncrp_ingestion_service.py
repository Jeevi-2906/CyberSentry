import csv
import io
import json
import uuid
from datetime import date, datetime
import openpyxl
from sqlalchemy.orm import Session
from app.algorithms.identifier_extractor import extract_comprehensive_indicators
from app.config import settings
from app.models import Officer, ComplaintImport, Complaint, ExtractedIdentifier
from app.services.correlation_service import correlate_indicators_for_entity
from app.services.evidence_service import compute_sha256_bytes

TARGET_FIELD_SYNONYMS = {
    "complaint_code": ["complaint id", "complaint_id", "ack no", "ack_no", "acknowledgement no", "complaint_code", "id"],
    "website_url": ["url", "website", "url / website", "fraud url", "website_url", "suspected url", "link"],
    "crime_additional_info": ["crime additional information", "additional details", "description", "details", "crime_additional_info", "remarks"],
    "suspect_details": ["suspect details", "suspect handle", "suspect", "suspect_details", "accused details"],
    "complaint_category": ["category", "crime category", "complaint_category", "sub category"],
    "complainant_district": ["district", "cyber cell", "complainant_district", "station"],
    "amount_reported_inr": ["amount", "amount inr", "loss amount", "amount_reported_inr", "fraud amount"],
    "complaint_date": ["date", "complaint date", "complaint_date", "incident date"],
}


def _parse_rows_from_bytes(file_bytes: bytes, filename: str) -> tuple[str, list[str], list[dict]]:
    lower = filename.lower()
    if lower.endswith(".csv"):
        text = file_bytes.decode("utf-8-sig", errors="replace")
        reader = csv.DictReader(io.StringIO(text))
        headers = list(reader.fieldnames or [])
        rows = [dict(r) for r in reader]
        return "csv", headers, rows
    if lower.endswith(".xlsx"):
        wb = openpyxl.load_workbook(io.BytesIO(file_bytes), read_only=True, data_only=True)
        ws = wb.active
        all_rows = list(ws.iter_rows(values_only=True))
        if not all_rows:
            return "xlsx", [], []
        headers = [str(c).strip() if c is not None else f"col_{idx}" for idx, c in enumerate(all_rows[0])]
        rows = []
        for raw in all_rows[1:]:
            if all(v is None or str(v).strip() == "" for v in raw):
                continue
            rows.append({headers[i]: ("" if raw[i] is None else str(raw[i]).strip()) for i in range(len(headers))})
        wb.close()
        return "xlsx", headers, rows
    raise ValueError("Unsupported file format. Only CSV and XLSX files are permitted.")


def auto_detect_mapping(headers: list[str]) -> dict[str, str | None]:
    mapping: dict[str, str | None] = {}
    lower_map = {h.lower().strip(): h for h in headers}
    for target, synonyms in TARGET_FIELD_SYNONYMS.items():
        matched = None
        for syn in synonyms:
            if syn in lower_map:
                matched = lower_map[syn]
                break
        if not matched:
            for h_low, h_orig in lower_map.items():
                if any(syn in h_low for syn in synonyms):
                    matched = h_orig
                    break
        mapping[target] = matched
    return mapping


def preview_ncrp_upload(file_bytes: bytes, filename: str) -> dict:
    if len(file_bytes) > settings.max_upload_mb * 1024 * 1024:
        raise ValueError(f"File exceeds {settings.max_upload_mb} MB upload limit.")
    file_type, headers, rows = _parse_rows_from_bytes(file_bytes, filename)
    if not headers:
        raise ValueError("Uploaded file has no header columns.")
    return {
        "filename": filename,
        "file_type": file_type,
        "headers": headers,
        "suggested_mapping": auto_detect_mapping(headers),
        "total_rows": len(rows),
        "preview_rows": rows[:15],
    }


def _parse_date_safe(val: str | None) -> date:
    if not val:
        return date.today()
    for fmt in ("%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y", "%Y/%m/%d"):
        try:
            return datetime.strptime(val.strip()[:10], fmt).date()
        except ValueError:
            continue
    return date.today()


def import_ncrp_upload(
    db: Session,
    officer: Officer,
    file_bytes: bytes,
    filename: str,
    column_mapping: dict[str, str | None] | None = None,
) -> dict:
    """Ingest NCRP CSV/XLSX, preserve original file, extract indicators, and run correlation."""
    if len(file_bytes) > settings.max_upload_mb * 1024 * 1024:
        raise ValueError(f"File exceeds {settings.max_upload_mb} MB upload limit.")

    file_type, headers, rows = _parse_rows_from_bytes(file_bytes, filename)
    mapping = column_mapping or auto_detect_mapping(headers)

    import_code = f"IMP-{uuid.uuid4().hex[:8].upper()}"
    safe_name = f"{import_code}_{filename.replace(' ', '_')}"
    saved_path = settings.uploads_dir / safe_name
    saved_path.write_bytes(file_bytes)
    file_sha256 = compute_sha256_bytes(file_bytes)

    imp = ComplaintImport(
        import_code=import_code,
        filename=filename,
        file_type=file_type,
        original_file_path=str(saved_path.name),
        file_sha256=file_sha256,
        column_mapping_json=mapping,
        total_records=len(rows),
        uploaded_by=officer.id,
    )
    db.add(imp)
    db.flush()

    success_count = 0
    failed_count = 0
    skipped_count = 0
    errors: list[dict] = []
    imported_complaints: list[dict] = []
    total_indicators_extracted = 0
    total_correlations = 0
    seen_codes_in_batch: set[str] = set()

    for idx, row in enumerate(rows, start=1):
        def _val(field: str) -> str:
            col = mapping.get(field)
            return (row.get(col) or "").strip() if col else ""

        comp_code = _val("complaint_code")
        url_raw = _val("website_url")
        add_info = _val("crime_additional_info")
        suspect = _val("suspect_details")
        category = _val("complaint_category") or "Other cyber-fraud website"
        district = _val("complainant_district") or "Cyber Cell Upload"
        amt_raw = _val("amount_reported_inr")
        date_raw = _val("complaint_date")

        if not comp_code:
            failed_count += 1
            errors.append({"row": idx, "reason": "Missing Complaint ID"})
            continue

        if comp_code in seen_codes_in_batch or db.query(Complaint).filter(Complaint.complaint_code == comp_code).first():
            skipped_count += 1
            errors.append({"row": idx, "complaint_code": comp_code, "reason": "Duplicate Complaint ID skipped"})
            continue

        if not (url_raw or add_info or suspect):
            failed_count += 1
            errors.append({"row": idx, "complaint_code": comp_code, "reason": "Missing URL and description"})
            continue

        seen_codes_in_batch.add(comp_code)

        try:
            amt = float(amt_raw.replace(",", "")) if amt_raw else 0.0
        except ValueError:
            amt = 0.0

        combined_text = " | ".join(p for p in [url_raw, add_info, suspect] if p)
        indicators = extract_comprehensive_indicators(combined_text, source_ref=comp_code)

        dom = next((i["normalized_value"] for i in indicators if i["identifier_type"] == "domain"), "")
        first_url = next((i["identifier_value"] for i in indicators if i["identifier_type"] == "url"), url_raw or (f"https://{dom}" if dom else "N/A"))
        first_phone = next((i["normalized_value"] for i in indicators if i["identifier_type"] == "phone"), None)
        first_upi = next((i["normalized_value"] for i in indicators if i["identifier_type"] == "upi"), None)
        first_email = next((i["normalized_value"] for i in indicators if i["identifier_type"] == "email"), None)

        if not dom and not indicators:
            failed_count += 1
            errors.append({"row": idx, "complaint_code": comp_code, "reason": "No valid domain or cyber indicators found"})
            continue

        c_row = Complaint(
            complaint_code=comp_code,
            import_id=imp.id,
            website_url=first_url,
            reported_domain=dom or "unknown-domain",
            reported_phone=first_phone,
            reported_upi=first_upi,
            reported_email=first_email,
            complaint_category=category,
            complainant_district=district,
            amount_reported_inr=amt,
            crime_additional_info=add_info,
            suspect_details=suspect,
            description=add_info or suspect,
            raw_row_json=row,
            intelligence_status="Previously Reported",
            source_type="ncrp_upload",
            complaint_date=_parse_date_safe(date_raw),
            investigation_status="Open",
        )
        db.add(c_row)
        db.flush()

        for ind in indicators:
            db.add(ExtractedIdentifier(
                complaint_id=c_row.id,
                identifier_type=ind["identifier_type"],
                identifier_value=ind["identifier_value"],
                normalized_value=ind["normalized_value"],
                extraction_method=ind["extraction_method"],
                confidence=ind["confidence"],
                source_type="complaint",
                source_ref=comp_code,
                context_snippet=ind["context_snippet"],
            ))
        total_indicators_extracted += len(indicators)

        matches = correlate_indicators_for_entity(
            db=db,
            source_entity_type="complaint",
            source_entity_id=c_row.id,
            indicators=indicators,
            exclude_complaint_id=c_row.id,
        )
        total_correlations += len(matches)

        success_count += 1
        imported_complaints.append({
            "id": c_row.id,
            "complaint_code": comp_code,
            "reported_domain": c_row.reported_domain,
            "indicators_count": len(indicators),
            "correlations_count": len(matches),
        })

    imp.successful_records = success_count
    imp.failed_records = failed_count
    imp.skipped_records = skipped_count
    imp.errors_json = errors
    db.commit()

    return {
        "import_id": imp.id,
        "import_code": imp.import_code,
        "filename": filename,
        "file_sha256": file_sha256,
        "total_records": imp.total_records,
        "successful_records": success_count,
        "failed_records": failed_count,
        "skipped_records": skipped_count,
        "total_indicators_extracted": total_indicators_extracted,
        "total_correlations": total_correlations,
        "errors": errors,
        "imported_complaints": imported_complaints,
    }
