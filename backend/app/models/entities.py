from datetime import datetime, date, timezone
from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    DateTime,
    Date,
    Boolean,
    Numeric,
    ForeignKey,
    JSON,
)
from sqlalchemy.orm import relationship
from app.database import Base


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


# 1. Officers & RBAC
class Officer(Base):
    __tablename__ = "officers"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False)
    full_name = Column(String(120), nullable=False)
    badge_number = Column(String(40), unique=True, nullable=False)
    role = Column(String(60), nullable=False, default="Cyber Crime Investigator")
    role_code = Column(String(32), nullable=False, default="investigator")
    department = Column(String(120), nullable=False, default="Cyber Patrolling & Digital Intelligence Unit")
    permissions_json = Column(JSON, nullable=True)
    password_hash = Column(String(255), nullable=False)
    is_demo = Column(Boolean, nullable=False, default=False)
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)


# 2. Audit Logs
class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    officer_id = Column(Integer, ForeignKey("officers.id", ondelete="SET NULL"), nullable=True)
    action = Column(String(100), nullable=False, index=True)
    target_type = Column(String(60), nullable=True)
    target_id = Column(String(80), nullable=True)
    details_json = Column(JSON, nullable=True)
    ip_address = Column(String(64), nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)


# 3. Websites / Domains
class Website(Base):
    __tablename__ = "websites"

    id = Column(Integer, primary_key=True, index=True)
    domain = Column(String(255), unique=True, nullable=False, index=True)
    url = Column(String(512), nullable=False)
    website_name = Column(String(255), nullable=True)
    category = Column(String(80), nullable=False, default="Investment Fraud")
    intelligence_status = Column(String(40), nullable=False, default="New")
    is_sample = Column(Boolean, nullable=False, default=False)
    is_benign_whitelisted = Column(Boolean, nullable=False, default=False)
    monitoring_enabled = Column(Boolean, nullable=False, default=False)
    status = Column(String(40), nullable=False, default="pending")
    first_seen_at = Column(DateTime, nullable=False, default=utcnow)
    last_scanned_at = Column(DateTime, nullable=True)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    investigations = relationship("Investigation", back_populates="website", cascade="all, delete-orphan")


# 4. Complaint Imports
class ComplaintImport(Base):
    __tablename__ = "complaint_imports"

    id = Column(Integer, primary_key=True, index=True)
    import_code = Column(String(40), unique=True, nullable=False)
    filename = Column(String(255), nullable=False)
    file_type = Column(String(20), nullable=False)
    original_file_path = Column(String(512), nullable=False)
    file_sha256 = Column(String(64), nullable=False)
    column_mapping_json = Column(JSON, nullable=True)
    total_records = Column(Integer, nullable=False, default=0)
    successful_records = Column(Integer, nullable=False, default=0)
    failed_records = Column(Integer, nullable=False, default=0)
    skipped_records = Column(Integer, nullable=False, default=0)
    errors_json = Column(JSON, nullable=True)
    uploaded_by = Column(Integer, ForeignKey("officers.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)


# 5. Complaints
class Complaint(Base):
    __tablename__ = "complaints"

    id = Column(Integer, primary_key=True, index=True)
    complaint_code = Column(String(64), unique=True, nullable=False, index=True)
    import_id = Column(Integer, ForeignKey("complaint_imports.id", ondelete="SET NULL"), nullable=True)
    website_url = Column(String(512), nullable=False)
    reported_domain = Column(String(255), nullable=False, index=True)
    reported_phone = Column(String(40), nullable=True, index=True)
    reported_upi = Column(String(120), nullable=True, index=True)
    reported_email = Column(String(160), nullable=True, index=True)
    complaint_category = Column(String(100), nullable=False)
    complainant_district = Column(String(100), nullable=False)
    amount_reported_inr = Column(Numeric(12, 2), nullable=False, default=0.0)
    crime_additional_info = Column(Text, nullable=True)
    suspect_details = Column(Text, nullable=True)
    description = Column(Text, nullable=True)
    raw_row_json = Column(JSON, nullable=True)
    intelligence_status = Column(String(40), nullable=False, default="Previously Reported")
    source_type = Column(String(30), nullable=False, default="demo_seed")
    complaint_date = Column(Date, nullable=False, default=date.today)
    investigation_status = Column(String(40), nullable=False, default="Open")
    created_at = Column(DateTime, nullable=False, default=utcnow)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)


# 6. Investigations
class Investigation(Base):
    __tablename__ = "investigations"

    id = Column(Integer, primary_key=True, index=True)
    investigation_code = Column(String(40), unique=True, nullable=False, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False, index=True)
    officer_id = Column(Integer, ForeignKey("officers.id", ondelete="RESTRICT"), nullable=False)
    status = Column(String(40), nullable=False, default="pending")
    original_url = Column(String(512), nullable=True)
    final_url = Column(String(512), nullable=True)
    redirect_history_json = Column(JSON, nullable=True)
    http_status = Column(Integer, nullable=True)
    page_title = Column(String(255), nullable=True)
    inspection_status = Column(String(60), nullable=False, default="pending")
    failure_reason = Column(Text, nullable=True)
    forms_analysis_json = Column(JSON, nullable=True)
    risk_score = Column(Numeric(5, 2), nullable=False, default=0.0)
    risk_level = Column(String(20), nullable=False, default="Low")
    total_criteria_count = Column(Integer, nullable=False, default=0)
    red_flag_count = Column(Integer, nullable=False, default=0)
    red_flag_percentage = Column(Numeric(5, 2), nullable=False, default=0.0)
    evidence_coverage_pct = Column(Numeric(5, 2), nullable=False, default=0.0)
    scoring_version = Column(String(24), nullable=False, default="v2.0")
    risk_summary = Column(Text, nullable=True)
    recommended_action = Column(Text, nullable=True)
    notes = Column(Text, nullable=True)
    scan_duration_ms = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime, nullable=False, default=utcnow)
    completed_at = Column(DateTime, nullable=True)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    website = relationship("Website", back_populates="investigations")
    officer = relationship("Officer")
    fingerprint = relationship("ScamDNAFingerprint", back_populates="investigation", uselist=False, cascade="all, delete-orphan")
    identifiers = relationship("ExtractedIdentifier", back_populates="investigation", cascade="all, delete-orphan")
    evidence_records = relationship("EvidenceRecord", back_populates="investigation", cascade="all, delete-orphan")


# 7. Scam DNA Fingerprints
class ScamDNAFingerprint(Base):
    __tablename__ = "scam_dna_fingerprints"

    id = Column(Integer, primary_key=True, index=True)
    investigation_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), unique=True, nullable=False)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False)
    text_summary = Column(Text, nullable=True)
    top_keywords_json = Column(JSON, nullable=True)
    clean_text = Column(Text, nullable=True)
    html_tag_distribution_json = Column(JSON, nullable=True)
    heading_structure_json = Column(JSON, nullable=True)
    form_count = Column(Integer, nullable=False, default=0)
    nav_link_count = Column(Integer, nullable=False, default=0)
    dom_signature = Column(Text, nullable=True)
    phash_value = Column(String(64), nullable=True)
    dhash_value = Column(String(64), nullable=True)
    screenshot_path = Column(String(512), nullable=True)
    payment_ids_json = Column(JSON, nullable=True)
    contact_info_json = Column(JSON, nullable=True)
    technical_info_json = Column(JSON, nullable=True)
    evidence_coverage_json = Column(JSON, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    investigation = relationship("Investigation", back_populates="fingerprint")
    website = relationship("Website")


# 8. Similarity Results
class SimilarityResult(Base):
    __tablename__ = "similarity_results"

    id = Column(Integer, primary_key=True, index=True)
    website_a_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False)
    website_b_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False)
    investigation_a_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    investigation_b_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    text_score = Column(Numeric(5, 2), nullable=False, default=0.0)
    structure_score = Column(Numeric(5, 2), nullable=False, default=0.0)
    visual_score = Column(Numeric(5, 2), nullable=False, default=0.0)
    payment_score = Column(Numeric(5, 2), nullable=False, default=0.0)
    contact_score = Column(Numeric(5, 2), nullable=False, default=0.0)
    technical_score = Column(Numeric(5, 2), nullable=False, default=0.0)
    overall_score = Column(Numeric(5, 2), nullable=False, default=0.0)
    coverage_ratio = Column(Numeric(5, 2), nullable=False, default=0.0)
    factor_details_json = Column(JSON, nullable=True)
    explanation_json = Column(JSON, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    website_a = relationship("Website", foreign_keys=[website_a_id])
    website_b = relationship("Website", foreign_keys=[website_b_id])


# 9. Extracted Indicators
class ExtractedIdentifier(Base):
    __tablename__ = "extracted_identifiers"

    id = Column(Integer, primary_key=True, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=True, index=True)
    investigation_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=True, index=True)
    complaint_id = Column(Integer, ForeignKey("complaints.id", ondelete="CASCADE"), nullable=True, index=True)
    identifier_type = Column(String(40), nullable=False, index=True)
    identifier_value = Column(String(255), nullable=False, index=True)
    normalized_value = Column(String(255), nullable=True, index=True)
    extraction_method = Column(String(30), nullable=False, default="regex")
    confidence = Column(Numeric(4, 2), nullable=False, default=0.90)
    source_type = Column(String(30), nullable=False, default="website")
    source_ref = Column(String(80), nullable=True)
    context_snippet = Column(String(512), nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    investigation = relationship("Investigation", back_populates="identifiers")


# 10. Intelligence Matches
class IntelligenceMatch(Base):
    __tablename__ = "intelligence_matches"

    id = Column(Integer, primary_key=True, index=True)
    source_entity_type = Column(String(40), nullable=False)
    source_entity_id = Column(Integer, nullable=False)
    original_indicator = Column(String(255), nullable=False)
    matched_indicator = Column(String(255), nullable=False)
    indicator_type = Column(String(40), nullable=False)
    match_type = Column(String(40), nullable=False)
    similarity_score = Column(Numeric(5, 2), nullable=False, default=100.0)
    source_record_type = Column(String(40), nullable=False)
    source_record_id = Column(String(80), nullable=False)
    related_complaint_id = Column(Integer, ForeignKey("complaints.id", ondelete="SET NULL"), nullable=True)
    intelligence_status = Column(String(40), nullable=False, default="Previously Reported")
    explanation = Column(Text, nullable=False)
    created_at = Column(DateTime, nullable=False, default=utcnow)


# 11. Domain & Infrastructure Intelligence
class DomainIntelligence(Base):
    __tablename__ = "domain_intelligence"

    id = Column(Integer, primary_key=True, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=True)
    domain = Column(String(255), nullable=False, index=True)
    registrar = Column(String(255), nullable=True)
    registration_date = Column(String(64), nullable=True)
    expiry_date = Column(String(64), nullable=True)
    domain_status_json = Column(JSON, nullable=True)
    abuse_contact = Column(String(255), nullable=True)
    a_records_json = Column(JSON, nullable=True)
    aaaa_records_json = Column(JSON, nullable=True)
    ns_records_json = Column(JSON, nullable=True)
    mx_records_json = Column(JSON, nullable=True)
    resolved_ips_json = Column(JSON, nullable=True)
    hosting_org = Column(String(255), nullable=True)
    asn_info = Column(String(120), nullable=True)
    cdn_proxy_indicators_json = Column(JSON, nullable=True)
    ssl_issuer = Column(String(255), nullable=True)
    ssl_subject = Column(String(255), nullable=True)
    ssl_not_before = Column(String(64), nullable=True)
    ssl_not_after = Column(String(64), nullable=True)
    ssl_details_json = Column(JSON, nullable=True)
    data_sources_json = Column(JSON, nullable=True)
    unavailable_fields_json = Column(JSON, nullable=True)
    lookup_errors_json = Column(JSON, nullable=True)
    retrieved_at = Column(DateTime, nullable=False, default=utcnow)


# 12. Blacklist Intelligence
class BlacklistRecord(Base):
    __tablename__ = "blacklist_records"

    id = Column(Integer, primary_key=True, index=True)
    indicator_type = Column(String(40), nullable=False, index=True)
    indicator_value = Column(String(255), nullable=False, index=True)
    status = Column(String(40), nullable=False, default="Reported")
    source_name = Column(String(120), nullable=False)
    source_reliability = Column(String(40), nullable=False, default="Demonstration")
    is_demo_record = Column(Boolean, nullable=False, default=True)
    reason = Column(Text, nullable=False)
    previous_action = Column(String(255), nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)


class BlacklistCheck(Base):
    __tablename__ = "blacklist_checks"

    id = Column(Integer, primary_key=True, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=True)
    matched_record_id = Column(Integer, ForeignKey("blacklist_records.id", ondelete="SET NULL"), nullable=True)
    matched_indicator = Column(String(255), nullable=True)
    status = Column(String(40), nullable=False, default="Not Found")
    source_name = Column(String(120), nullable=False)
    is_demo_match = Column(Boolean, nullable=False, default=True)
    match_reason = Column(Text, nullable=True)
    checked_at = Column(DateTime, nullable=False, default=utcnow)


# 13. Payment Intelligence & Payment Risk
class PaymentIntelligence(Base):
    __tablename__ = "payment_intelligence"

    id = Column(Integer, primary_key=True, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, unique=True)
    payment_methods_json = Column(JSON, nullable=True)
    upi_ids_json = Column(JSON, nullable=True)
    beneficiary_names_json = Column(JSON, nullable=True)
    gateway_names_json = Column(JSON, nullable=True)
    gateway_domains_json = Column(JSON, nullable=True)
    payment_urls_json = Column(JSON, nullable=True)
    qr_indicators_json = Column(JSON, nullable=True)
    payment_contacts_json = Column(JSON, nullable=True)
    red_flags_json = Column(JSON, nullable=True)
    evidence_locations_json = Column(JSON, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)


class PaymentRiskResult(Base):
    __tablename__ = "payment_risk_results"

    id = Column(Integer, primary_key=True, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, unique=True)
    payment_risk_score = Column(Numeric(5, 2), nullable=False, default=0.0)
    payment_risk_level = Column(String(20), nullable=False, default="Low")
    methods_count = Column(Integer, nullable=False, default=0)
    identifiers_count = Column(Integer, nullable=False, default=0)
    red_flag_count = Column(Integer, nullable=False, default=0)
    breakdown_json = Column(JSON, nullable=True)
    scoring_version = Column(String(24), nullable=False, default="pay-v1.0")
    verification_status = Column(String(40), nullable=False, default="Pending Human Review")
    created_at = Column(DateTime, nullable=False, default=utcnow)


# 14. Website Red Flags, Classification & Officer Verification
class WebsiteRedFlag(Base):
    __tablename__ = "website_red_flags"

    id = Column(Integer, primary_key=True, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(160), nullable=False)
    category = Column(String(60), nullable=False)
    severity = Column(String(20), nullable=False)
    weight = Column(Numeric(5, 2), nullable=False, default=5.0)
    explanation = Column(Text, nullable=False)
    evidence = Column(Text, nullable=True)
    source = Column(String(80), nullable=False)
    verification_status = Column(String(40), nullable=False, default="Pending Review")
    detected_at = Column(DateTime, nullable=False, default=utcnow)


class WebsiteClassification(Base):
    __tablename__ = "website_classifications"

    id = Column(Integer, primary_key=True, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, unique=True)
    recommended_category = Column(String(100), nullable=False)
    confidence = Column(Numeric(5, 2), nullable=False, default=0.0)
    reasons_json = Column(JSON, nullable=True)
    supporting_evidence_json = Column(JSON, nullable=True)
    is_ai_assisted = Column(Boolean, nullable=False, default=True)
    llm_status = Column(String(80), nullable=False, default="Deterministic Rules (Local LLM Unavailable)")
    created_at = Column(DateTime, nullable=False, default=utcnow)


class OfficerVerification(Base):
    __tablename__ = "officer_verifications"

    id = Column(Integer, primary_key=True, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False, index=True)
    investigation_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    officer_id = Column(Integer, ForeignKey("officers.id", ondelete="RESTRICT"), nullable=False)
    original_ai_category = Column(String(100), nullable=False)
    final_category = Column(String(100), nullable=False)
    decision = Column(String(60), nullable=False)
    red_flag_decisions_json = Column(JSON, nullable=True)
    remarks = Column(Text, nullable=True)
    evidence_refs_json = Column(JSON, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)


# 15. Fraud Campaigns & Persistent Network Relationships
class FraudCampaign(Base):
    __tablename__ = "fraud_campaigns"

    id = Column(Integer, primary_key=True, index=True)
    campaign_code = Column(String(40), unique=True, nullable=False)
    cluster_key = Column(String(64), unique=True, nullable=True, index=True)
    campaign_name = Column(String(180), nullable=False)
    cluster_risk_level = Column(String(20), nullable=False, default="Medium")
    website_count = Column(Integer, nullable=False, default=0)
    shared_indicator_count = Column(Integer, nullable=False, default=0)
    summary = Column(Text, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    relationships = relationship("CampaignRelationship", back_populates="campaign", cascade="all, delete-orphan")


class CampaignRelationship(Base):
    __tablename__ = "campaign_relationships"

    id = Column(Integer, primary_key=True, index=True)
    campaign_id = Column(Integer, ForeignKey("fraud_campaigns.id", ondelete="CASCADE"), nullable=False)
    source_node = Column(String(255), nullable=False)
    target_node = Column(String(255), nullable=False)
    relationship_type = Column(String(60), nullable=False)
    evidence_label = Column(String(255), nullable=False)
    confidence = Column(String(40), nullable=False, default="Deterministic Match")
    source_name = Column(String(80), nullable=False, default="CyberSentry Engine")
    weight = Column(Numeric(5, 2), nullable=False, default=1.0)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    campaign = relationship("FraudCampaign", back_populates="relationships")


# 16. Evidence Records & Verification Trail
class EvidenceRecord(Base):
    __tablename__ = "evidence_records"

    id = Column(Integer, primary_key=True, index=True)
    evidence_code = Column(String(40), unique=True, nullable=False)
    investigation_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False)
    artifact_type = Column(String(60), nullable=False)
    artifact_path = Column(String(512), nullable=True)
    artifact_payload_json = Column(Text, nullable=True)
    sha256_hash = Column(String(64), nullable=False)
    source_info = Column(String(255), nullable=False)
    collected_at = Column(DateTime, nullable=False, default=utcnow)
    last_verified_at = Column(DateTime, nullable=True)
    verification_status = Column(String(40), nullable=False, default="recorded")

    investigation = relationship("Investigation", back_populates="evidence_records")
    website = relationship("Website")


class EvidenceVerification(Base):
    __tablename__ = "evidence_verifications"

    id = Column(Integer, primary_key=True, index=True)
    evidence_id = Column(Integer, ForeignKey("evidence_records.id", ondelete="CASCADE"), nullable=False)
    officer_id = Column(Integer, ForeignKey("officers.id", ondelete="SET NULL"), nullable=True)
    recorded_sha256 = Column(String(64), nullable=False)
    recomputed_sha256 = Column(String(64), nullable=False)
    verification_status = Column(String(40), nullable=False)
    notes = Column(Text, nullable=True)
    verified_at = Column(DateTime, nullable=False, default=utcnow)


# 17. Investigation Reports & Section 79(3)(b) Draft Notices
class InvestigationReport(Base):
    __tablename__ = "investigation_reports"

    id = Column(Integer, primary_key=True, index=True)
    report_code = Column(String(40), unique=True, nullable=False)
    investigation_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False)
    generated_by = Column(Integer, ForeignKey("officers.id", ondelete="SET NULL"), nullable=True)
    file_path = Column(String(512), nullable=False)
    sha256_hash = Column(String(64), nullable=False)
    created_at = Column(DateTime, nullable=False, default=utcnow)


class DraftNotice(Base):
    __tablename__ = "draft_notices"

    id = Column(Integer, primary_key=True, index=True)
    notice_code = Column(String(40), unique=True, nullable=False)
    investigation_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False)
    verification_id = Column(Integer, ForeignKey("officer_verifications.id", ondelete="SET NULL"), nullable=True)
    created_by = Column(Integer, ForeignKey("officers.id", ondelete="RESTRICT"), nullable=False)
    recipient_placeholder = Column(String(255), nullable=False, default="[INTERMEDIARY / NODAL OFFICER PLACEHOLDER]")
    legal_context = Column(Text, nullable=False)
    evidence_refs_json = Column(JSON, nullable=True)
    draft_status = Column(String(60), nullable=False, default="Draft - Pending Human Review")
    pdf_path = Column(String(512), nullable=True)
    docx_path = Column(String(512), nullable=True)
    officer_remarks = Column(Text, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)


# 18. Periodic Monitoring & Alerts
class MonitoringTarget(Base):
    __tablename__ = "monitoring_targets"

    id = Column(Integer, primary_key=True, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False, unique=True)
    domain = Column(String(255), nullable=False, index=True)
    url = Column(String(512), nullable=False)
    frequency_minutes = Column(Integer, nullable=False, default=60)
    checks_config_json = Column(JSON, nullable=True)
    status = Column(String(30), nullable=False, default="active")
    last_checked_at = Column(DateTime, nullable=True)
    next_check_at = Column(DateTime, nullable=True)
    last_snapshot_json = Column(JSON, nullable=True)
    last_error = Column(Text, nullable=True)
    created_by = Column(Integer, ForeignKey("officers.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)


class MonitoringHistory(Base):
    __tablename__ = "monitoring_history"

    id = Column(Integer, primary_key=True, index=True)
    target_id = Column(Integer, ForeignKey("monitoring_targets.id", ondelete="CASCADE"), nullable=False, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False)
    status = Column(String(30), nullable=False)
    changes_detected_json = Column(JSON, nullable=True)
    previous_snapshot_json = Column(JSON, nullable=True)
    current_snapshot_json = Column(JSON, nullable=True)
    alert_generated = Column(Boolean, nullable=False, default=False)
    error_message = Column(Text, nullable=True)
    checked_at = Column(DateTime, nullable=False, default=utcnow)


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_code = Column(String(40), unique=True, nullable=False)
    investigation_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False)
    related_website_id = Column(Integer, ForeignKey("websites.id", ondelete="SET NULL"), nullable=True)
    alert_category = Column(String(40), nullable=False, default="similarity")
    severity = Column(String(20), nullable=False, default="High")
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    similarity_score = Column(Numeric(5, 2), nullable=True)
    is_acknowledged = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    website = relationship("Website", foreign_keys=[website_id])
    related_website = relationship("Website", foreign_keys=[related_website_id])
