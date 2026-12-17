USE AISafetyIncidents;

CREATE OR REPLACE VIEW confirmedIncidents AS
SELECT eventID, reportMonth, eventName, AIRole, vectorID,
       channelIn, authority, channelOut, outcome
FROM events
WHERE eventType = 'incident' AND verificationStatus = 'confirmed';

CREATE OR REPLACE VIEW vectorSummary AS
SELECT v.vectorName, COUNT(e.eventID) AS event_count
FROM riskVectors AS v
LEFT JOIN events AS e ON e.vectorID = v.vectorID
GROUP BY v.vectorID, v.vectorName;

CREATE OR REPLACE VIEW eventSourceCounts AS
SELECT e.eventID, e.eventName, COUNT(es.sourceID) AS source_count
FROM events AS e
LEFT JOIN eventSources AS es ON es.eventID = e.eventID
GROUP BY e.eventID, e.eventName;