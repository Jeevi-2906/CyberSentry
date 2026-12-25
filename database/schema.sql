-- ScamTrace AI MySQL Schema
CREATE DATABASE IF NOT EXISTS scamtrace_ai CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE scamtrace_ai;

-- 1. Officers
CREATE TABLE IF NOT EXISTS officers (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(64) NOT NULL UNIQUE,
    full_name VARCHAR(120) NOT NULL,
    badge_number VARCHAR(40) NOT NULL UNIQUE,
    role VARCHAR(60) NOT NULL DEFAULT 'Cyber Crime Investigator',
    department VARCHAR(120) NOT NULL DEFAULT 'Cyber Patrolling & Digital Intelligence Unit',
    password_hash VARCHAR(255) NOT NULL,
    is_demo TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 2. Websites
CREATE TABLE IF NOT EXISTS websites (
    id INT AUTO_INCREMENT PRIMARY KEY,
    domain VARCHAR(255) NOT NULL UNIQUE,
    url VARCHAR(512) NOT NULL,
    website_name VARCHAR(255) NULL,
    category VARCHAR(80) NOT NULL DEFAULT 'Investment Fraud',
    is_sample TINYINT(1) NOT NULL DEFAULT 0,
    status VARCHAR(40) NOT NULL DEFAULT 'pending',
    first_seen_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_scanned_at DATETIME NULL
) ENGINE=InnoDB;

-- 3. Investigations
CREATE TABLE IF NOT EXISTS investigations (
    id INT AUTO_INCREMENT PRIMARY KEY,
    investigation_code VARCHAR(40) NOT NULL UNIQUE,
    website_id INT NOT NULL,
    officer_id INT NOT NULL,
    status VARCHAR(40) NOT NULL DEFAULT 'pending',
    risk_score DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    risk_level VARCHAR(20) NOT NULL DEFAULT 'Low',
    risk_summary TEXT NULL,
    recommended_action TEXT NULL,
    notes TEXT NULL,
    scan_duration_ms INT NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at DATETIME NULL,
    CONSTRAINT fk_inv_website FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    CONSTRAINT fk_inv_officer FOREIGN KEY (officer_id) REFERENCES officers(id) ON DELETE RESTRICT,
    INDEX idx_inv_website (website_id),
    INDEX idx_inv_risk (risk_level, risk_score)
) ENGINE=InnoDB;

-- 4. Scam DNA Fingerprints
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

-- 5. Similarity Results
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

-- 6. Extracted Identifiers
CREATE TABLE IF NOT EXISTS extracted_identifiers (
    id INT AUTO_INCREMENT PRIMARY KEY,
    website_id INT NOT NULL,
    investigation_id INT NOT NULL,
    identifier_type VARCHAR(40) NOT NULL,
    identifier_value VARCHAR(255) NOT NULL,
    context_snippet VARCHAR(512) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_ident_website FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    CONSTRAINT fk_ident_inv FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
    INDEX idx_ident_lookup (identifier_type, identifier_value)
) ENGINE=InnoDB;

-- 7. Complaints (Fictional Demonstration Records)
CREATE TABLE IF NOT EXISTS complaints (
    id INT AUTO_INCREMENT PRIMARY KEY,
    complaint_code VARCHAR(40) NOT NULL UNIQUE,
    website_url VARCHAR(512) NOT NULL,
    reported_domain VARCHAR(255) NOT NULL,
    reported_phone VARCHAR(40) NULL,
    reported_upi VARCHAR(120) NULL,
    reported_email VARCHAR(160) NULL,
    complaint_category VARCHAR(100) NOT NULL,
    complainant_district VARCHAR(100) NOT NULL,
    amount_reported_inr DECIMAL(12,2) NOT NULL DEFAULT 0.00,
    description TEXT NULL,
    complaint_date DATE NOT NULL,
    investigation_status VARCHAR(40) NOT NULL DEFAULT 'Open',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_comp_domain (reported_domain),
    INDEX idx_comp_upi (reported_upi),
    INDEX idx_comp_phone (reported_phone)
) ENGINE=InnoDB;

-- 8. Fraud Campaigns
CREATE TABLE IF NOT EXISTS fraud_campaigns (
    id INT AUTO_INCREMENT PRIMARY KEY,
    campaign_code VARCHAR(40) NOT NULL UNIQUE,
    campaign_name VARCHAR(180) NOT NULL,
    cluster_risk_level VARCHAR(20) NOT NULL DEFAULT 'Medium',
    website_count INT NOT NULL DEFAULT 0,
    shared_indicator_count INT NOT NULL DEFAULT 0,
    summary TEXT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 9. Campaign Relationships
CREATE TABLE IF NOT EXISTS campaign_relationships (
    id INT AUTO_INCREMENT PRIMARY KEY,
    campaign_id INT NOT NULL,
    source_node VARCHAR(255) NOT NULL,
    target_node VARCHAR(255) NOT NULL,
    relationship_type VARCHAR(60) NOT NULL,
    evidence_label VARCHAR(255) NOT NULL,
    weight DECIMAL(5,2) NOT NULL DEFAULT 1.00,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_rel_campaign FOREIGN KEY (campaign_id) REFERENCES fraud_campaigns(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 10. Evidence Records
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

-- 11. Alerts
CREATE TABLE IF NOT EXISTS alerts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    alert_code VARCHAR(40) NOT NULL UNIQUE,
    investigation_id INT NOT NULL,
    website_id INT NOT NULL,
    related_website_id INT NULL,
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
