USE AISafetyIncidents;

-- faster filters on record type and status (q1, q2, q6, confirmed incidents view)
CREATE INDEX idx_events_type ON events (eventType);
CREATE INDEX idx_security_status ON securityDetails (verificationStatus);

-- faster filters on authority and outcome (q5, q8, q9, q12)
CREATE INDEX idx_security_authority ON securityDetails (authority);
CREATE INDEX idx_security_outcome ON securityDetails (outcome);

-- faster category lookups by framework (q11, q12, q15)
CREATE INDEX idx_categories_framework ON riskCategories (framework);
