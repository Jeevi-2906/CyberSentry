-- ScamTrace AI Demonstration Seed Data (Fictional Only)
USE scamtrace_ai;

-- Demo Officer Account (Password: TNPolice@2026)
INSERT INTO officers (username, full_name, badge_number, role, department, password_hash, is_demo)
VALUES (
    'inspector.demo',
    'Inspector Aravind Kumar (Demo)',
    'TNCC-DEMO-2026',
    'Cyber Patrolling Officer',
    'TN Cyber Crime Wing - Demo Unit',
    '$2b$12$EIJmodAEtdE5gw/Uyq6OOOxK9irTlaGOlM0E1mzdvFk6.wF2vxToa',
    1
) ON DUPLICATE KEY UPDATE full_name = VALUES(full_name);

-- Synthetic Sample Websites
INSERT INTO websites (domain, url, website_name, category, is_sample, status)
VALUES
    ('invest-example.in', 'https://invest-example.in', 'Apex Sovereign Capital', 'Fake Investment Portal', 1, 'pending'),
    ('quick-profit-example.in', 'https://quick-profit-example.in', 'Rapid Yield Trade', 'Fake Investment Portal', 1, 'pending'),
    ('secure-return-example.in', 'https://secure-return-example.in', 'Shield Return Partners', 'Fake Investment Portal', 1, 'pending')
ON DUPLICATE KEY UPDATE website_name = VALUES(website_name);

-- Fictional Citizen Complaints for Correlation Demonstration
INSERT INTO complaints (
    complaint_code, website_url, reported_domain, reported_phone, reported_upi,
    reported_email, complaint_category, complainant_district, amount_reported_inr,
    description, complaint_date, investigation_status
) VALUES
    (
        'CMP-2026-1001',
        'https://invest-example.in',
        'invest-example.in',
        '+919800011223',
        'wealthdesk.demo@okaxis',
        'support@invest-example.in',
        'Investment Fraud',
        'Chennai Cyber Cell',
        45000.00,
        'Fictional demo complaint: Citizen lured via assured 7.2% daily return scheme and asked to transfer Rs. 45,000 to UPI wealthdesk.demo@okaxis.',
        '2026-12-10',
        'Under Investigation'
    ),
    (
        'CMP-2026-1002',
        'https://quick-profit-example.in',
        'quick-profit-example.in',
        '+919800044556',
        'wealthdesk.demo@okaxis',
        'care@quick-profit-example.in',
        'Fake Trading App / Portal',
        'Coimbatore Cyber Cell',
        25000.00,
        'Fictional demo complaint: Complainant deposited Rs. 25,000 for Turbo Pool plan; withdrawal blocked unless additional UTR fee paid.',
        '2026-12-14',
        'Open'
    ),
    (
        'CMP-2026-1003',
        'https://secure-return-example.in',
        'secure-return-example.in',
        '+919800011223',
        'shielddesk.demo@okaxis',
        'help@secure-return-example.in',
        'Investment Fraud',
        'Madurai Cyber Cell',
        30000.00,
        'Fictional demo complaint: Victim contacted on messaging desk +91 98000 11223 for Premier Shield Tier deposit using ref MERCHANT-DEMO-9901.',
        '2026-12-18',
        'Open'
    ),
    (
        'CMP-2026-1004',
        'https://quick-profit-example.in',
        'quick-profit-example.in',
        '+919800044556',
        'rapidpay.demo@ybl',
        'care@quick-profit-example.in',
        'UPI Collection Scam',
        'Tiruchirappalli Cyber Cell',
        15000.00,
        'Fictional demo complaint: Backup UPI handle rapidpay.demo@ybl used after initial deposit request.',
        '2026-12-20',
        'Open'
    ),
    (
        'CMP-2026-1005',
        'https://bonus-vault-example.in',
        'bonus-vault-example.in',
        '+919800077889',
        'vaultdesk.demo@icici',
        'desk@bonus-vault-example.in',
        'Task & Deposit Fraud',
        'Salem Cyber Cell',
        12000.00,
        'Fictional demo complaint: Unrelated baseline demo record for filter verification.',
        '2026-12-05',
        'Reviewed'
    )
ON DUPLICATE KEY UPDATE description = VALUES(description);
