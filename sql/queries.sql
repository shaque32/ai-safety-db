USE AISafetyIncidents;

-- Q1. How many records are incidents, vulnerability disclosures, and threat reports?
SELECT eventType, COUNT(*) AS event_count
FROM events
GROUP BY eventType
ORDER BY event_count DESC;

-- Q2. How many incidents were reported in each year?
SELECT YEAR(reportMonth) AS report_year, COUNT(*) AS incident_count
FROM events
WHERE eventType = 'incident'
GROUP BY YEAR(reportMonth)
ORDER BY report_year;

-- Q3. Most common vectors among confirmed incidents.
SELECT v.vectorName, COUNT(*) AS incident_count
FROM confirmedIncidents AS e
JOIN riskVectors AS v ON v.vectorID = e.vectorID
GROUP BY v.vectorName
ORDER BY incident_count DESC;

-- Q4. Most common outcomes for each AI role.
SELECT AIRole, outcome, COUNT(*) AS event_count
FROM events
GROUP BY AIRole, outcome
ORDER BY AIRole, event_count DESC;

-- Q5. Confirmed incidents with database authority and data destruction, with sources.
SELECT e.eventID, e.eventName, s.sourceURL
FROM confirmedIncidents AS e
JOIN eventSources AS es ON es.eventID = e.eventID
JOIN sourceDocs AS s ON s.sourceID = es.sourceID
WHERE e.authority = 'database' AND e.outcome = 'data-destruction'
ORDER BY e.reportMonth DESC;

-- Q6. Most common input channels in vulnerability disclosures.
SELECT channelIn, COUNT(*) AS disclosure_count
FROM events
WHERE eventType = 'vulnerability-disclosure'
GROUP BY channelIn
ORDER BY disclosure_count DESC;

-- Q7. Adversarial vs non-adversarial events by vector.
SELECT v.vectorName,
       SUM(e.adversarial = TRUE)  AS adversarial_count,
       SUM(e.adversarial = FALSE) AS non_adversarial_count
FROM events AS e
JOIN riskVectors AS v ON v.vectorID = e.vectorID
GROUP BY v.vectorName
ORDER BY v.vectorName;

-- Q8. Vectors linked to data exfiltration in confirmed incidents.
SELECT v.vectorName, COUNT(*) AS exfil_count
FROM confirmedIncidents AS e
JOIN riskVectors AS v ON v.vectorID = e.vectorID
WHERE e.outcome = 'data-exfiltration'
GROUP BY v.vectorName
ORDER BY exfil_count DESC;

-- Q9. Outcomes of confirmed incidents that involved shell execution.
SELECT outcome, COUNT(*) AS incident_count
FROM confirmedIncidents
WHERE authority = 'shell/exec'
GROUP BY outcome
ORDER BY incident_count DESC;

-- Q10. Authority levels seen with indirect prompt injection.
SELECT e.authority, COUNT(*) AS event_count
FROM events AS e
JOIN riskVectors AS v ON v.vectorID = e.vectorID
WHERE v.vectorName = 'indirect-injection'
GROUP BY e.authority
ORDER BY event_count DESC;

-- Q11. Most common OWASP Agentic categories in confirmed incidents.
SELECT c.categoryCode, COUNT(DISTINCT e.eventID) AS incident_count
FROM confirmedIncidents AS e
JOIN eventCategories AS ec ON ec.eventID = e.eventID
JOIN riskCategories AS c ON c.categoryID = ec.categoryID
WHERE c.framework = 'OWASP_AGENTIC'
GROUP BY c.categoryCode
ORDER BY incident_count DESC;

-- Q12. OWASP LLM categories mapped to data-exfiltration events.
SELECT c.categoryCode, COUNT(DISTINCT e.eventID) AS event_count
FROM events AS e
JOIN eventCategories AS ec ON ec.eventID = e.eventID
JOIN riskCategories AS c ON c.categoryID = ec.categoryID
WHERE c.framework = 'OWASP_LLM' AND e.outcome = 'data-exfiltration'
GROUP BY c.categoryCode
ORDER BY event_count DESC;

-- Q13. Events with more than one evidence source (uses the view).
SELECT eventID, eventName, source_count
FROM eventSourceCounts
WHERE source_count > 1
ORDER BY source_count DESC;

-- Q14. Events with no OWASP or MITRE ATLAS mapping.
SELECT e.eventID, e.eventName, e.eventType
FROM events AS e
LEFT JOIN eventCategories AS ec ON ec.eventID = e.eventID
WHERE ec.eventID IS NULL;

-- Q15. Events mapped to both an OWASP LLM and an OWASP Agentic category.
SELECT e.eventID, e.eventName
FROM events AS e
WHERE e.eventID IN (SELECT ec.eventID FROM eventCategories AS ec
                    JOIN riskCategories AS c ON c.categoryID = ec.categoryID
                    WHERE c.framework = 'OWASP_LLM')
  AND e.eventID IN (SELECT ec.eventID FROM eventCategories AS ec
                    JOIN riskCategories AS c ON c.categoryID = ec.categoryID
                    WHERE c.framework = 'OWASP_AGENTIC')
ORDER BY e.eventID;