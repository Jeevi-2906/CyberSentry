-- CyberSentry MySQL Extended Schema (Non-Destructive)
CREATE DATABASE IF NOT EXISTS scamtrace_ai CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE scamtrace_ai;

-- 1. Officers & RBAC
CREATE TABLE IF NOT EXISTS officers (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(64) NOT NULL UNIQUE,
    full_name VARCHAR(120) NOT NULL,
    badge_number VARCHAR(40) NOT NULL UNIQUE,
    role VARCHAR(60) NOT NULL DEFAULT 'Cyber Crime Investigator',
    role_code VARCHAR(32) NOT NULL DEFAULT 'investigator',
    department VARCHAR(120) NOT NULL DEFAULT 'Cyber Patrolling & Digital Intelligence Unit',
    permissions_json JSON NULL,
    password_hash VARCHAR(255) NOT NULL,
    is_demo TINYINT(1) NOT NULL DEFAULT 0,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS audit_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    officer_id INT NULL,
    action VARCHAR(100) NOT NULL,
    target_type VARCHAR(60) NULL,
    target_id VARCHAR(80) NULL,
    details_json JSON NULL,
    ip_address VARCHAR(64) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_audit_action (action),
    CONSTRAINT fk_audit_officer FOREIGN KEY (officer_id) REFERENCES officers(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- 2. Websites / Domains
CREATE TABLE IF NOT EXISTS websites (
    id INT AUTO_INCREMENT PRIMARY KEY,
    domain VARCHAR(255) NOT NULL UNIQUE,
    url VARCHAR(512) NOT NULL,
    website_name VARCHAR(255) NULL,
    category VARCHAR(80) NOT NULL DEFAULT 'Investment Fraud',
    intelligence_status VARCHAR(40) NOT NULL DEFAULT 'New',
    is_sample TINYINT(1) NOT NULL DEFAULT 0,
    is_benign_whitelisted TINYINT(1) NOT NULL DEFAULT 0,
    monitoring_enabled TINYINT(1) NOT NULL DEFAULT 0,
    status VARCHAR(40) NOT NULL DEFAULT 'pending',
    first_seen_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_scanned_at DATETIME NULL,
    updated_at DATETIME NULL
) ENGINE=InnoDB;

-- 3. Complaint Imports & Complaints
CREATE TABLE IF NOT EXISTS complaint_imports (
    id INT AUTO_INCREMENT PRIMARY KEY,
    import_code VARCHAR(40) NOT NULL UNIQUE,
    filename VARCHAR(255) NOT NULL,
    file_type VARCHAR(20) NOT NULL,
    original_file_path VARCHAR(512) NOT NULL,
    file_sha256 CHAR(64) NOT NULL,
    column_mapping_json JSON NULL,
    total_records INT NOT NULL DEFAULT 0,
    successful_records INT NOT NULL DEFAULT 0,
    failed_records INT NOT NULL DEFAULT 0,
    skipped_records INT NOT NULL DEFAULT 0,
    errors_json JSON NULL,
    uploaded_by INT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_imp_officer FOREIGN KEY (uploaded_by) REFERENCES officers(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS complaints (
    id INT AUTO_INCREMENT PRIMARY KEY,
    complaint_code VARCHAR(64) NOT NULL UNIQUE,
    import_id INT NULL,
    website_url VARCHAR(512) NOT NULL,
    reported_domain VARCHAR(255) NOT NULL,
    reported_phone VARCHAR(40) NULL,
    reported_upi VARCHAR(120) NULL,
    reported_email VARCHAR(160) NULL,
    complaint_category VARCHAR(100) NOT NULL,
    complainant_district VARCHAR(100) NOT NULL,
    amount_reported_inr DECIMAL(12,2) NOT NULL DEFAULT 0.00,
    crime_additional_info TEXT NULL,
    suspect_details TEXT NULL,
    description TEXT NULL,
    raw_row_json JSON NULL,
    intelligence_status VARCHAR(40) NOT NULL DEFAULT 'Previously Reported',
    source_type VARCHAR(30) NOT NULL DEFAULT 'demo_seed',
    complaint_date DATE NOT NULL,
    investigation_status VARCHAR(40) NOT NULL DEFAULT 'Open',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NULL,
    INDEX idx_comp_domain (reported_domain),
    INDEX idx_comp_upi (reported_upi),
    INDEX idx_comp_phone (reported_phone),
    CONSTRAINT fk_comp_import FOREIGN KEY (import_id) REFERENCES complaint_imports(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- 4. Investigations
CREATE TABLE IF NOT EXISTS investigations (
    id INT AUTO_INCREMENT PRIMARY KEY,
    investigation_code VARCHAR(40) NOT NULL UNIQUE,
    website_id INT NOT NULL,
    officer_id INT NOT NULL,
    status VARCHAR(40) NOT NULL DEFAULT 'pending',
    original_url VARCHAR(512) NULL,
    final_url VARCHAR(512) NULL,
    redirect_history_json JSON NULL,
    http_status INT NULL,
    page_title VARCHAR(255) NULL,
    inspection_status VARCHAR(60) NOT NULL DEFAULT 'completed',
    failure_reason TEXT NULL,
    forms_analysis_json JSON NULL,
    risk_score DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    risk_level VARCHAR(20) NOT NULL DEFAULT 'Low',
    total_criteria_count INT NOT NULL DEFAULT 0,
    red_flag_count INT NOT NULL DEFAULT 0,
    red_flag_percentage DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    evidence_coverage_pct DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    scoring_version VARCHAR(24) NOT NULL DEFAULT 'v2.0',
    risk_summary TEXT NULL,
    recommended_action TEXT NULL,
    notes TEXT NULL,
    scan_duration_ms INT NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at DATETIME NULL,
    updated_at DATETIME NULL,
    CONSTRAINT fk_inv_website FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    CONSTRAINT fk_inv_officer FOREIGN KEY (officer_id) REFERENCES officers(id) ON DELETE RESTRICT,
    INDEX idx_inv_website (website_id),
    INDEX idx_inv_risk (risk_level, risk_score)
) ENGINE=InnoDB;

-- 5. Scam DNA Fingerprints & Similarity Results
CREATE TABLE IF NOT EXISTS scam_dna_fingerprints (
    id INT AUTO_INCREMENT PRIMARY KEY,
    investigation_id INT NOT NULL UNIQUE,
    website_id INT NOT NULL,
    text_summary TEXT NULL,
    top_keywords_json JSON NULL,
    clean_text MEDIUMTEXT NULL,
    html_tag_distribution_json JSON NULL,
    heading_structure_json JSON NULL,
    form_count INT NOT NULL DEFAULT 0,
    nav_link_count INT NOT NULL DEFAULT 0,
    dom_signature TEXT NULL,
    phash_value VARCHAR(64) NULL,
    dhash_value VARCHAR(64) NULL,
    screenshot_path VARCHAR(512) NULL,
    payment_ids_json JSON NULL,
    contact_info_json JSON NULL,
    technical_info_json JSON NULL,
    evidence_coverage_json JSON NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_dna_investigation FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
    CONSTRAINT fk_dna_website FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS similarity_results (
    id INT AUTO_INCREMENT PRIMARY KEY,
    website_a_id INT NOT NULL,
    website_b_id INT NOT NULL,
    investigation_a_id INT NOT NULL,
    investigation_b_id INT NOT NULL,
    text_score DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    structure_score DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    visual_score DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    payment_score DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    contact_score DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    technical_score DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    overall_score DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    coverage_ratio DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    factor_details_json JSON NULL,
    explanation_json JSON NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_sim_site_a FOREIGN KEY (website_a_id) REFERENCES websites(id) ON DELETE CASCADE,
    CONSTRAINT fk_sim_site_b FOREIGN KEY (website_b_id) REFERENCES websites(id) ON DELETE CASCADE,
    CONSTRAINT fk_sim_inv_a FOREIGN KEY (investigation_a_id) REFERENCES investigations(id) ON DELETE CASCADE,
    CONSTRAINT fk_sim_inv_b FOREIGN KEY (investigation_b_id) REFERENCES investigations(id) ON DELETE CASCADE,
    INDEX idx_sim_pair (website_a_id, website_b_id)
) ENGINE=InnoDB;

-- 6. Extracted Indicators & Intelligence Correlation
CREATE TABLE IF NOT EXISTS extracted_identifiers (
    id INT AUTO_INCREMENT PRIMARY KEY,
    website_id INT NULL,
    investigation_id INT NULL,
    complaint_id INT NULL,
    identifier_type VARCHAR(40) NOT NULL,
    identifier_value VARCHAR(255) NOT NULL,
    normalized_value VARCHAR(255) NULL,
    extraction_method VARCHAR(30) NOT NULL DEFAULT 'regex',
    confidence DECIMAL(4,2) NOT NULL DEFAULT 0.90,
    source_type VARCHAR(30) NOT NULL DEFAULT 'website',
    source_ref VARCHAR(80) NULL,
    context_snippet VARCHAR(512) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_ident_website FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    CONSTRAINT fk_ident_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
    CONSTRAINT fk_ident_comp FOREIGN KEY (complaint_id) REFERENCES complaints(id) ON DELETE CASCADE,
    INDEX idx_ident_lookup (identifier_type, identifier_value),
    INDEX idx_ident_norm (normalized_value)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS intelligence_matches (
    id INT AUTO_INCREMENT PRIMARY KEY,
    source_entity_type VARCHAR(40) NOT NULL,
    source_entity_id INT NOT NULL,
    original_indicator VARCHAR(255) NOT NULL,
    matched_indicator VARCHAR(255) NOT NULL,
    indicator_type VARCHAR(40) NOT NULL,
    match_type VARCHAR(40) NOT NULL,
    similarity_score DECIMAL(5,2) NOT NULL DEFAULT 100.00,
    source_record_type VARCHAR(40) NOT NULL,
    source_record_id VARCHAR(80) NOT NULL,
    related_complaint_id INT NULL,
    intelligence_status VARCHAR(40) NOT NULL DEFAULT 'Previously Reported',
    explanation TEXT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_match_comp FOREIGN KEY (related_complaint_id) REFERENCES complaints(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- 7. Domain & Blacklist Intelligence
CREATE TABLE IF NOT EXISTS domain_intelligence (
    id INT AUTO_INCREMENT PRIMARY KEY,
    website_id INT NOT NULL,
    investigation_id INT NULL,
    domain VARCHAR(255) NOT NULL,
    registrar VARCHAR(255) NULL,
    registration_date VARCHAR(64) NULL,
    expiry_date VARCHAR(64) NULL,
    domain_status_json JSON NULL,
    abuse_contact VARCHAR(255) NULL,
    a_records_json JSON NULL,
    aaaa_records_json JSON NULL,
    ns_records_json JSON NULL,
    mx_records_json JSON NULL,
    resolved_ips_json JSON NULL,
    hosting_org VARCHAR(255) NULL,
    asn_info VARCHAR(120) NULL,
    cdn_proxy_indicators_json JSON NULL,
    ssl_issuer VARCHAR(255) NULL,
    ssl_subject VARCHAR(255) NULL,
    ssl_not_before VARCHAR(64) NULL,
    ssl_not_after VARCHAR(64) NULL,
    ssl_details_json JSON NULL,
    data_sources_json JSON NULL,
    unavailable_fields_json JSON NULL,
    lookup_errors_json JSON NULL,
    retrieved_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_domintel_site FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    CONSTRAINT fk_domintel_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS blacklist_records (
    id INT AUTO_INCREMENT PRIMARY KEY,
    indicator_type VARCHAR(40) NOT NULL,
    indicator_value VARCHAR(255) NOT NULL,
    status VARCHAR(40) NOT NULL DEFAULT 'Reported',
    source_name VARCHAR(120) NOT NULL,
    source_reliability VARCHAR(40) NOT NULL DEFAULT 'Demonstration',
    is_demo_record TINYINT(1) NOT NULL DEFAULT 1,
    reason TEXT NOT NULL,
    previous_action VARCHAR(255) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_bl_lookup (indicator_type, indicator_value)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS blacklist_checks (
    id INT AUTO_INCREMENT PRIMARY KEY,
    website_id INT NOT NULL,
    investigation_id INT NULL,
    matched_record_id INT NULL,
    matched_indicator VARCHAR(255) NULL,
    status VARCHAR(40) NOT NULL DEFAULT 'Not Found',
    source_name VARCHAR(120) NOT NULL,
    is_demo_match TINYINT(1) NOT NULL DEFAULT 1,
    match_reason TEXT NULL,
    checked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_blchk_site FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    CONSTRAINT fk_blchk_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
    CONSTRAINT fk_blchk_rec FOREIGN KEY (matched_record_id) REFERENCES blacklist_records(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- 8. Payment Intelligence & Payment Risk
CREATE TABLE IF NOT EXISTS payment_intelligence (
    id INT AUTO_INCREMENT PRIMARY KEY,
    website_id INT NOT NULL,
    investigation_id INT NOT NULL UNIQUE,
    payment_methods_json JSON NULL,
    upi_ids_json JSON NULL,
    beneficiary_names_json JSON NULL,
    gateway_names_json JSON NULL,
    gateway_domains_json JSON NULL,
    payment_urls_json JSON NULL,
    qr_indicators_json JSON NULL,
    payment_contacts_json JSON NULL,
    red_flags_json JSON NULL,
    evidence_locations_json JSON NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_payintel_site FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    CONSTRAINT fk_payintel_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS payment_risk_results (
    id INT AUTO_INCREMENT PRIMARY KEY,
    website_id INT NOT NULL,
    investigation_id INT NOT NULL UNIQUE,
    payment_risk_score DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    payment_risk_level VARCHAR(20) NOT NULL DEFAULT 'Low',
    methods_count INT NOT NULL DEFAULT 0,
    identifiers_count INT NOT NULL DEFAULT 0,
    red_flag_count INT NOT NULL DEFAULT 0,
    breakdown_json JSON NULL,
    scoring_version VARCHAR(24) NOT NULL DEFAULT 'pay-v1.0',
    verification_status VARCHAR(40) NOT NULL DEFAULT 'Pending Human Review',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_payrisk_site FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    CONSTRAINT fk_payrisk_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 9. Red Flags, Classifications & Officer Verifications
CREATE TABLE IF NOT EXISTS website_red_flags (
    id INT AUTO_INCREMENT PRIMARY KEY,
    website_id INT NOT NULL,
    investigation_id INT NOT NULL,
    name VARCHAR(160) NOT NULL,
    category VARCHAR(60) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    weight DECIMAL(5,2) NOT NULL DEFAULT 5.00,
    explanation TEXT NOT NULL,
    evidence TEXT NULL,
    source VARCHAR(80) NOT NULL,
    verification_status VARCHAR(40) NOT NULL DEFAULT 'Pending Review',
    detected_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_rf_site FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    CONSTRAINT fk_rf_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS website_classifications (
    id INT AUTO_INCREMENT PRIMARY KEY,
    website_id INT NOT NULL,
    investigation_id INT NOT NULL UNIQUE,
    recommended_category VARCHAR(100) NOT NULL,
    confidence DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    reasons_json JSON NULL,
    supporting_evidence_json JSON NULL,
    is_ai_assisted TINYINT(1) NOT NULL DEFAULT 1,
    llm_status VARCHAR(80) NOT NULL DEFAULT 'Deterministic Rules',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_cls_site FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    CONSTRAINT fk_cls_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS officer_verifications (
    id INT AUTO_INCREMENT PRIMARY KEY,
    website_id INT NOT NULL,
    investigation_id INT NOT NULL,
    officer_id INT NOT NULL,
    original_ai_category VARCHAR(100) NOT NULL,
    final_category VARCHAR(100) NOT NULL,
    decision VARCHAR(60) NOT NULL,
    red_flag_decisions_json JSON NULL,
    remarks TEXT NULL,
    evidence_refs_json JSON NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_ov_site FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    CONSTRAINT fk_ov_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
    CONSTRAINT fk_ov_officer FOREIGN KEY (officer_id) REFERENCES officers(id) ON DELETE RESTRICT
) ENGINE=InnoDB;

-- 10. Campaigns & Persistent Network Relationships
CREATE TABLE IF NOT EXISTS fraud_campaigns (
    id INT AUTO_INCREMENT PRIMARY KEY,
    campaign_code VARCHAR(40) NOT NULL UNIQUE,
    cluster_key VARCHAR(64) NULL UNIQUE,
    campaign_name VARCHAR(180) NOT NULL,
    cluster_risk_level VARCHAR(20) NOT NULL DEFAULT 'Medium',
    website_count INT NOT NULL DEFAULT 0,
    shared_indicator_count INT NOT NULL DEFAULT 0,
    summary TEXT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS campaign_relationships (
    id INT AUTO_INCREMENT PRIMARY KEY,
    campaign_id INT NOT NULL,
    source_node VARCHAR(255) NOT NULL,
    target_node VARCHAR(255) NOT NULL,
    relationship_type VARCHAR(60) NOT NULL,
    evidence_label VARCHAR(255) NOT NULL,
    confidence VARCHAR(40) NOT NULL DEFAULT 'Deterministic Match',
    source_name VARCHAR(80) NOT NULL DEFAULT 'CyberSentry Engine',
    weight DECIMAL(5,2) NOT NULL DEFAULT 1.00,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_rel_campaign FOREIGN KEY (campaign_id) REFERENCES fraud_campaigns(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 11. Evidence Preservation, Reports, Draft Notices, Monitoring & Alerts
CREATE TABLE IF NOT EXISTS evidence_records (
    id INT AUTO_INCREMENT PRIMARY KEY,
    evidence_code VARCHAR(40) NOT NULL UNIQUE,
    investigation_id INT NOT NULL,
    website_id INT NOT NULL,
    artifact_type VARCHAR(60) NOT NULL,
    artifact_path VARCHAR(512) NULL,
    artifact_payload_json MEDIUMTEXT NULL,
    sha256_hash CHAR(64) NOT NULL,
    source_info VARCHAR(255) NOT NULL,
    collected_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_verified_at DATETIME NULL,
    verification_status VARCHAR(40) NOT NULL DEFAULT 'recorded',
    CONSTRAINT fk_ev_investigation FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
    CONSTRAINT fk_ev_website FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS evidence_verifications (
    id INT AUTO_INCREMENT PRIMARY KEY,
    evidence_id INT NOT NULL,
    officer_id INT NULL,
    recorded_sha256 CHAR(64) NOT NULL,
    recomputed_sha256 CHAR(64) NOT NULL,
    verification_status VARCHAR(40) NOT NULL,
    notes TEXT NULL,
    verified_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_evv_rec FOREIGN KEY (evidence_id) REFERENCES evidence_records(id) ON DELETE CASCADE,
    CONSTRAINT fk_evv_off FOREIGN KEY (officer_id) REFERENCES officers(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS investigation_reports (
    id INT AUTO_INCREMENT PRIMARY KEY,
    report_code VARCHAR(40) NOT NULL UNIQUE,
    investigation_id INT NOT NULL,
    website_id INT NOT NULL,
    generated_by INT NULL,
    file_path VARCHAR(512) NOT NULL,
    sha256_hash CHAR(64) NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_rep_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
    CONSTRAINT fk_rep_site FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    CONSTRAINT fk_rep_off FOREIGN KEY (generated_by) REFERENCES officers(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS draft_notices (
    id INT AUTO_INCREMENT PRIMARY KEY,
    notice_code VARCHAR(40) NOT NULL UNIQUE,
    investigation_id INT NOT NULL,
    website_id INT NOT NULL,
    verification_id INT NULL,
    created_by INT NOT NULL,
    recipient_placeholder VARCHAR(255) NOT NULL,
    legal_context TEXT NOT NULL,
    evidence_refs_json JSON NULL,
    draft_status VARCHAR(60) NOT NULL DEFAULT 'Draft - Pending Human Review',
    pdf_path VARCHAR(512) NULL,
    docx_path VARCHAR(512) NULL,
    officer_remarks TEXT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NULL,
    CONSTRAINT fk_not_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
    CONSTRAINT fk_not_site FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    CONSTRAINT fk_not_ver FOREIGN KEY (verification_id) REFERENCES officer_verifications(id) ON DELETE SET NULL,
    CONSTRAINT fk_not_off FOREIGN KEY (created_by) REFERENCES officers(id) ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS monitoring_targets (
    id INT AUTO_INCREMENT PRIMARY KEY,
    website_id INT NOT NULL UNIQUE,
    domain VARCHAR(255) NOT NULL,
    url VARCHAR(512) NOT NULL,
    frequency_minutes INT NOT NULL DEFAULT 60,
    checks_config_json JSON NULL,
    status VARCHAR(30) NOT NULL DEFAULT 'active',
    last_checked_at DATETIME NULL,
    next_check_at DATETIME NULL,
    last_snapshot_json JSON NULL,
    last_error TEXT NULL,
    created_by INT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NULL,
    CONSTRAINT fk_mon_site FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    CONSTRAINT fk_mon_off FOREIGN KEY (created_by) REFERENCES officers(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS monitoring_history (
    id INT AUTO_INCREMENT PRIMARY KEY,
    target_id INT NOT NULL,
    website_id INT NOT NULL,
    status VARCHAR(30) NOT NULL,
    changes_detected_json JSON NULL,
    previous_snapshot_json JSON NULL,
    current_snapshot_json JSON NULL,
    alert_generated TINYINT(1) NOT NULL DEFAULT 0,
    error_message TEXT NULL,
    checked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_monh_tgt FOREIGN KEY (target_id) REFERENCES monitoring_targets(id) ON DELETE CASCADE,
    CONSTRAINT fk_monh_site FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS alerts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    alert_code VARCHAR(40) NOT NULL UNIQUE,
    investigation_id INT NULL,
    website_id INT NOT NULL,
    related_website_id INT NULL,
    alert_category VARCHAR(40) NOT NULL DEFAULT 'similarity',
    severity VARCHAR(20) NOT NULL DEFAULT 'High',
    title VARCHAR(255) NOT NULL,
    description TEXT NOT NULL,
    similarity_score DECIMAL(5,2) NULL,
    is_acknowledged TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_alert_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
    CONSTRAINT fk_alert_site FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    CONSTRAINT fk_alert_related FOREIGN KEY (related_website_id) REFERENCES websites(id) ON DELETE SET NULL
) ENGINE=InnoDB;
