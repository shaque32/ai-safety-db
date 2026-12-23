USE AISafetyIncidents;

CREATE OR REPLACE VIEW confirmedIncidents AS
SELECT e.eventID, e.reportMonth, e.eventName, sd.AIRole, sd.vectorID,
       sd.channelIn, sd.authority, sd.channelOut, sd.outcome
FROM events AS e
JOIN securityDetails AS sd ON sd.eventID = e.eventID
WHERE e.eventType = 'incident' AND sd.verificationStatus = 'confirmed';

CREATE OR REPLACE VIEW vectorSummary AS
SELECT v.vectorName, COUNT(sd.eventID) AS event_count
FROM riskVectors AS v
LEFT JOIN securityDetails AS sd ON sd.vectorID = v.vectorID
GROUP BY v.vectorID, v.vectorName;

CREATE OR REPLACE VIEW eventSourceCounts AS
SELECT e.eventID, e.eventName, COUNT(es.sourceID) AS source_count
FROM events AS e
LEFT JOIN eventSources AS es ON es.eventID = e.eventID
GROUP BY e.eventID, e.eventName;