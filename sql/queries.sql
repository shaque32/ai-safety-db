USE AISafetyIncidents;

-- q1. record counts by event type
SELECT eventType, COUNT(*) AS event_count
FROM events
GROUP BY eventType
ORDER BY event_count DESC;

-- q2. incidents per year (report month, or incident date if no report month)
SELECT YEAR(COALESCE(reportMonth, incidentDate)) AS event_year, COUNT(*) AS incident_count
FROM events
WHERE eventType = 'incident'
GROUP BY event_year
ORDER BY event_year;

-- q3. most common vectors among confirmed incidents
SELECT v.vectorName, COUNT(*) AS incident_count
FROM confirmedIncidents AS e
JOIN riskVectors AS v ON v.vectorID = e.vectorID
GROUP BY v.vectorName
ORDER BY incident_count DESC;

-- q4. most common outcomes for each ai role
SELECT AIRole, outcome, COUNT(*) AS event_count
FROM securityDetails
GROUP BY AIRole, outcome
ORDER BY AIRole, event_count DESC;

-- q5. confirmed incidents with database authority and data destruction, with sources
SELECT e.eventID, e.eventName, s.sourceURL
FROM confirmedIncidents AS e
JOIN eventSources AS es ON es.eventID = e.eventID
JOIN sourceDocs AS s ON s.sourceID = es.sourceID
WHERE e.authority = 'database' AND e.outcome = 'data-destruction'
ORDER BY e.reportMonth DESC;

-- q6. most common input channels in vulnerability disclosures
SELECT sd.channelIn, COUNT(*) AS disclosure_count
FROM events AS e
JOIN securityDetails AS sd ON sd.eventID = e.eventID
WHERE e.eventType = 'vulnerability-disclosure'
GROUP BY sd.channelIn
ORDER BY disclosure_count DESC;

-- q7. adversarial vs non-adversarial events by vector
SELECT v.vectorName,
       SUM(sd.adversarial = TRUE)  AS adversarial_count,
       SUM(sd.adversarial = FALSE) AS non_adversarial_count
FROM securityDetails AS sd
JOIN riskVectors AS v ON v.vectorID = sd.vectorID
GROUP BY v.vectorName
ORDER BY v.vectorName;

-- q8. vectors linked to data exfiltration in confirmed incidents
SELECT v.vectorName, COUNT(*) AS exfil_count
FROM confirmedIncidents AS e
JOIN riskVectors AS v ON v.vectorID = e.vectorID
WHERE e.outcome = 'data-exfiltration'
GROUP BY v.vectorName
ORDER BY exfil_count DESC;

-- q9. outcomes of confirmed incidents with shell execution
SELECT outcome, COUNT(*) AS incident_count
FROM confirmedIncidents
WHERE authority = 'shell/exec'
GROUP BY outcome
ORDER BY incident_count DESC;

-- q10. authority levels seen with indirect prompt injection
SELECT sd.authority, COUNT(*) AS event_count
FROM securityDetails AS sd
JOIN riskVectors AS v ON v.vectorID = sd.vectorID
WHERE v.vectorName = 'indirect-injection'
GROUP BY sd.authority
ORDER BY event_count DESC;

-- q11. most common owasp agentic categories in confirmed incidents
SELECT c.categoryCode, COUNT(DISTINCT e.eventID) AS incident_count
FROM confirmedIncidents AS e
JOIN eventCategories AS ec ON ec.eventID = e.eventID
JOIN riskCategories AS c ON c.categoryID = ec.categoryID
WHERE c.framework = 'OWASP_AGENTIC'
GROUP BY c.categoryCode
ORDER BY incident_count DESC;

-- q12. owasp llm categories mapped to data-exfiltration events
SELECT c.categoryCode, COUNT(DISTINCT sd.eventID) AS event_count
FROM securityDetails AS sd
JOIN eventCategories AS ec ON ec.eventID = sd.eventID
JOIN riskCategories AS c ON c.categoryID = ec.categoryID
WHERE c.framework = 'OWASP_LLM' AND sd.outcome = 'data-exfiltration'
GROUP BY c.categoryCode
ORDER BY event_count DESC;

-- q13. events with more than one evidence source (from the view)
SELECT eventID, eventName, source_count
FROM eventSourceCounts
WHERE source_count > 1
ORDER BY source_count DESC;

-- q14. original events with no owasp or mitre atlas mapping (aiid uses neither)
SELECT e.eventID, e.eventName, e.eventType
FROM events AS e
JOIN securityDetails AS sd ON sd.eventID = e.eventID
WHERE e.eventID NOT IN (SELECT ec.eventID FROM eventCategories AS ec
                        JOIN riskCategories AS c ON c.categoryID = ec.categoryID
                        WHERE c.framework <> 'MIT_AI_RISK');

-- q15. events mapped to both an owasp llm and an owasp agentic category
SELECT e.eventID, e.eventName
FROM events AS e
WHERE e.eventID IN (SELECT ec.eventID FROM eventCategories AS ec
                    JOIN riskCategories AS c ON c.categoryID = ec.categoryID
                    WHERE c.framework = 'OWASP_LLM')
  AND e.eventID IN (SELECT ec.eventID FROM eventCategories AS ec
                    JOIN riskCategories AS c ON c.categoryID = ec.categoryID
                    WHERE c.framework = 'OWASP_AGENTIC')
ORDER BY e.eventID;


-- q16. entities that developed and deployed a system in same incident
SELECT en.entityID, en.entityName, COUNT(DISTINCT d.eventID) AS incident_count
FROM eventEntities AS d
JOIN eventEntities AS p ON d.eventID = p.eventID AND d.entityID = p.entityID
JOIN entities AS en ON en.entityID = d.entityID
JOIN events AS e ON e.eventID = d.eventID
WHERE d.involvementRole = 'developer' AND p.involvementRole = 'deployer' AND e.eventType = 'incident'
GROUP BY en.entityID, en.entityName
ORDER BY incident_count DESC, en.entityName;

-- q17. developers with more incidents than the avg developer
SELECT en.entityName, d.incident_count
FROM entities AS en
JOIN (
    SELECT ee.entityID, COUNT(DISTINCT ee.eventID) AS incident_count
    FROM eventEntities AS ee
    JOIN events AS e ON e.eventID = ee.eventID
    WHERE ee.involvementRole = 'developer' AND e.eventType = 'incident'
    GROUP BY ee.entityID
) AS d ON d.entityID = en.entityID
WHERE d.incident_count > (
    SELECT AVG(incident_count)
    FROM (
        SELECT ee.entityID, COUNT(DISTINCT ee.eventID) AS incident_count
        FROM eventEntities AS ee
        JOIN events AS e ON e.eventID = ee.eventID
        WHERE ee.involvementRole = 'developer' AND e.eventType = 'incident'
        GROUP BY ee.entityID
    ) AS counts
)
ORDER BY d.incident_count DESC, en.entityName;

-- q18. entities involved in incidents every year from 2023-2025
SELECT en.entityID, en.entityName
FROM entities AS en
JOIN eventEntities AS ee ON ee.entityID = en.entityID
JOIN events AS e ON e.eventID = ee.eventID
WHERE e.eventType = 'incident'
  AND YEAR(COALESCE(e.incidentDate, e.reportMonth)) BETWEEN 2023 AND 2025
GROUP BY en.entityID, en.entityName
HAVING COUNT(DISTINCT YEAR(COALESCE(e.incidentDate, e.reportMonth))) = 3
ORDER BY en.entityName;

-- q19. documented harms by intent including harm annotation coverage
SELECT c.intent, ht.harmTypeName, c.total_incidents, c.annotated_incidents,
       ROUND(100.0 * c.annotated_incidents / c.total_incidents, 2) AS coverage_pct,
       COALESCE(h.harm_count, 0) AS harm_count,
       ROUND(100.0 * COALESCE(h.harm_count, 0) /
             NULLIF(c.annotated_incidents, 0), 2) AS pct_of_annotated
FROM (
    SELECT cd.intent, COUNT(DISTINCT e.eventID) AS total_incidents,
           COUNT(DISTINCT eh.eventID) AS annotated_incidents
    FROM events AS e
    JOIN causalDetails AS cd ON cd.eventID = e.eventID
    LEFT JOIN eventHarms AS eh ON eh.eventID = e.eventID
    WHERE e.eventType = 'incident'
    GROUP BY cd.intent
) AS c
CROSS JOIN harmTypes AS ht
LEFT JOIN (
    SELECT cd.intent, eh.harmTypeID, COUNT(DISTINCT e.eventID) AS harm_count
    FROM events AS e
    JOIN causalDetails AS cd ON cd.eventID = e.eventID
    JOIN eventHarms AS eh ON eh.eventID = e.eventID
    WHERE e.eventType = 'incident'
    GROUP BY cd.intent, eh.harmTypeID
) AS h ON h.intent = c.intent AND h.harmTypeID = ht.harmTypeID
ORDER BY c.intent, harm_count DESC, ht.harmTypeName;

-- q20. most common mit risk domain in each year w ties
SELECT d.event_year, d.categoryCode, d.categoryName, d.incident_count
FROM (
    SELECT YEAR(COALESCE(e.incidentDate, e.reportMonth)) AS event_year,
           p.categoryID, p.categoryCode, p.categoryName,
           COUNT(DISTINCT e.eventID) AS incident_count
    FROM events AS e
    JOIN eventCategories AS ec ON ec.eventID = e.eventID
    JOIN riskCategories AS c ON c.categoryID = ec.categoryID
    JOIN riskCategories AS p ON p.categoryID = c.parentCategoryID
    WHERE e.eventType = 'incident' AND c.framework = 'MIT_AI_RISK'
      AND p.framework = 'MIT_AI_RISK'
      AND COALESCE(e.incidentDate, e.reportMonth) IS NOT NULL
    GROUP BY event_year, p.categoryID, p.categoryCode, p.categoryName
) AS d
WHERE NOT EXISTS (
    SELECT 1
    FROM events AS e
    JOIN eventCategories AS ec ON ec.eventID = e.eventID
    JOIN riskCategories AS c ON c.categoryID = ec.categoryID
    JOIN riskCategories AS p ON p.categoryID = c.parentCategoryID
    WHERE e.eventType = 'incident' AND c.framework = 'MIT_AI_RISK'
      AND p.framework = 'MIT_AI_RISK'
      AND YEAR(COALESCE(e.incidentDate, e.reportMonth)) = d.event_year
    GROUP BY p.categoryID
    HAVING COUNT(DISTINCT e.eventID) > d.incident_count
)
ORDER BY d.event_year, d.categoryCode;