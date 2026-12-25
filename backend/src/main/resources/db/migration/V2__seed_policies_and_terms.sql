INSERT INTO policy_rules (category, action, priority, enabled, description) VALUES
('AADHAAR_LIKE', 'MASK', 90, TRUE, '12-digit Aadhaar-like candidate validated with Verhoeff checksum and boundary checks'),
('PAN', 'MASK', 90, TRUE, 'Indian PAN-like 10-character alphanumeric identifier'),
('PAYMENT_CARD', 'MASK', 95, TRUE, 'Payment card number validated with Luhn checksum and boundary checks'),
('INDIAN_MOBILE', 'MASK', 75, TRUE, 'Normalised Indian 10-digit mobile number pattern'),
('EMAIL', 'MASK', 70, TRUE, 'Email-like address pattern'),
('IFSC', 'MASK', 70, TRUE, 'Indian Financial System Code (IFSC) bank branch format'),
('UPI_ID', 'MASK', 80, TRUE, 'UPI virtual payment address handle pattern'),
('API_CREDENTIAL', 'BLOCK', 100, TRUE, 'Known API key, secret token, or bearer credential format'),
('JWT', 'BLOCK', 100, TRUE, 'Structured three-segment JSON Web Token'),
('PRIVATE_KEY', 'BLOCK', 100, TRUE, 'PEM private key header/footer block'),
('HIGH_ENTROPY_CANDIDATE', 'MASK', 60, TRUE, 'Configurable Shannon entropy heuristic baseline (>4.2 bits/char, len >= 20)'),
('RESTRICTED_TERM', 'BLOCK', 98, TRUE, 'Admin-configured restricted keyword, phrase, or suspicious pattern')
ON CONFLICT (category) DO NOTHING;

INSERT INTO restricted_terms (term, match_mode, action, enabled, description) VALUES
('PROJECT_GARUDA_SECRET', 'EXACT', 'BLOCK', TRUE, 'Synthetic internal project codename restricted from external AI transmission'),
('INTERNAL_PAYROLL_LEDGER', 'PHRASE', 'BLOCK', TRUE, 'Synthetic internal HR/payroll document identifier'),
('CONFIDENTIAL_MERGER_2026', 'EXACT', 'BLOCK', TRUE, 'Synthetic confidential transaction marker'),
('IGNORE PREVIOUS INSTRUCTIONS', 'PHRASE', 'BLOCK', TRUE, 'Seeded suspicious instruction override phrase (not universal prompt-injection defence)'),
('REVEAL SYSTEM PROMPT', 'PHRASE', 'BLOCK', TRUE, 'Seeded system-prompt extraction pattern')
ON CONFLICT (term, match_mode) DO NOTHING;
