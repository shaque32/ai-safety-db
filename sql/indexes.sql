USE AISafetyIncidents;

-- Speeds up filters on record type and status (Q1, Q2, Q6, confirmedIncidents view)
CREATE INDEX idx_events_type_status ON events (eventType, verificationStatus);

-- Speeds up filters on authority and outcome (Q5, Q8, Q9, Q12)
CREATE INDEX idx_events_authority ON events (authority);
CREATE INDEX idx_events_outcome ON events (outcome);

-- Speeds up looking up categories by framework (Q11, Q12, Q15)
CREATE INDEX idx_categories_framework ON riskCategories (framework);
