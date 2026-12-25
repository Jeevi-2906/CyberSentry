from datetime import datetime, date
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


# Officers
class Officer(Base):
    __tablename__ = "officers"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False)
    full_name = Column(String(120), nullable=False)
    badge_number = Column(String(40), unique=True, nullable=False)
    role = Column(String(60), nullable=False, default="Cyber Crime Investigator")
    department = Column(String(120), nullable=False, default="Cyber Patrolling & Digital Intelligence Unit")
    password_hash = Column(String(255), nullable=False)
    is_demo = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


# Websites
class Website(Base):
    __tablename__ = "websites"

    id = Column(Integer, primary_key=True, index=True)
    domain = Column(String(255), unique=True, nullable=False)
    url = Column(String(512), nullable=False)
    website_name = Column(String(255), nullable=True)
    category = Column(String(80), nullable=False, default="Investment Fraud")
    is_sample = Column(Boolean, nullable=False, default=False)
    status = Column(String(40), nullable=False, default="pending")
    first_seen_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    last_scanned_at = Column(DateTime, nullable=True)

    investigations = relationship("Investigation", back_populates="website", cascade="all, delete-orphan")


# Investigations
class Investigation(Base):
    __tablename__ = "investigations"

    id = Column(Integer, primary_key=True, index=True)
    investigation_code = Column(String(40), unique=True, nullable=False)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False)
    officer_id = Column(Integer, ForeignKey("officers.id", ondelete="RESTRICT"), nullable=False)
    status = Column(String(40), nullable=False, default="pending")
    risk_score = Column(Numeric(5, 2), nullable=False, default=0.0)
    risk_level = Column(String(20), nullable=False, default="Low")
    risk_summary = Column(Text, nullable=True)
    recommended_action = Column(Text, nullable=True)
    notes = Column(Text, nullable=True)
    scan_duration_ms = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)

    website = relationship("Website", back_populates="investigations")
    officer = relationship("Officer")
    fingerprint = relationship("ScamDNAFingerprint", back_populates="investigation", uselist=False, cascade="all, delete-orphan")
    identifiers = relationship("ExtractedIdentifier", back_populates="investigation", cascade="all, delete-orphan")
    evidence_records = relationship("EvidenceRecord", back_populates="investigation", cascade="all, delete-orphan")


# Scam DNA Fingerprints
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
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    investigation = relationship("Investigation", back_populates="fingerprint")
    website = relationship("Website")


# Similarity Results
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
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    website_a = relationship("Website", foreign_keys=[website_a_id])
    website_b = relationship("Website", foreign_keys=[website_b_id])


# Extracted Identifiers
class ExtractedIdentifier(Base):
    __tablename__ = "extracted_identifiers"

    id = Column(Integer, primary_key=True, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False)
    investigation_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    identifier_type = Column(String(40), nullable=False)
    identifier_value = Column(String(255), nullable=False)
    context_snippet = Column(String(512), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    investigation = relationship("Investigation", back_populates="identifiers")


# Complaints
class Complaint(Base):
    __tablename__ = "complaints"

    id = Column(Integer, primary_key=True, index=True)
    complaint_code = Column(String(40), unique=True, nullable=False)
    website_url = Column(String(512), nullable=False)
    reported_domain = Column(String(255), nullable=False)
    reported_phone = Column(String(40), nullable=True)
    reported_upi = Column(String(120), nullable=True)
    reported_email = Column(String(160), nullable=True)
    complaint_category = Column(String(100), nullable=False)
    complainant_district = Column(String(100), nullable=False)
    amount_reported_inr = Column(Numeric(12, 2), nullable=False, default=0.0)
    description = Column(Text, nullable=True)
    complaint_date = Column(Date, nullable=False, default=date.today)
    investigation_status = Column(String(40), nullable=False, default="Open")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


# Fraud Campaigns
class FraudCampaign(Base):
    __tablename__ = "fraud_campaigns"

    id = Column(Integer, primary_key=True, index=True)
    campaign_code = Column(String(40), unique=True, nullable=False)
    campaign_name = Column(String(180), nullable=False)
    cluster_risk_level = Column(String(20), nullable=False, default="Medium")
    website_count = Column(Integer, nullable=False, default=0)
    shared_indicator_count = Column(Integer, nullable=False, default=0)
    summary = Column(Text, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    relationships = relationship("CampaignRelationship", back_populates="campaign", cascade="all, delete-orphan")


# Campaign Relationships
class CampaignRelationship(Base):
    __tablename__ = "campaign_relationships"

    id = Column(Integer, primary_key=True, index=True)
    campaign_id = Column(Integer, ForeignKey("fraud_campaigns.id", ondelete="CASCADE"), nullable=False)
    source_node = Column(String(255), nullable=False)
    target_node = Column(String(255), nullable=False)
    relationship_type = Column(String(60), nullable=False)
    evidence_label = Column(String(255), nullable=False)
    weight = Column(Numeric(5, 2), nullable=False, default=1.0)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    campaign = relationship("FraudCampaign", back_populates="relationships")


# Evidence Records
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
    collected_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    last_verified_at = Column(DateTime, nullable=True)
    verification_status = Column(String(40), nullable=False, default="recorded")

    investigation = relationship("Investigation", back_populates="evidence_records")
    website = relationship("Website")


# Alerts
class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_code = Column(String(40), unique=True, nullable=False)
    investigation_id = Column(Integer, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False)
    related_website_id = Column(Integer, ForeignKey("websites.id", ondelete="SET NULL"), nullable=True)
    severity = Column(String(20), nullable=False, default="High")
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    similarity_score = Column(Numeric(5, 2), nullable=True)
    is_acknowledged = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    website = relationship("Website", foreign_keys=[website_id])
    related_website = relationship("Website", foreign_keys=[related_website_id])
