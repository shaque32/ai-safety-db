USE AISafetyIncidents;

-- which harms show up together in the same incident?

-- how many incidents have a harm listed
-- no harm listed means we don't know, not that nobody was hurt
SELECT COUNT(DISTINCT eh.eventID) AS eligible_incidents,
       COUNT(DISTINCT e.eventID) AS all_incidents
FROM events AS e
LEFT JOIN eventHarms AS eh ON eh.eventID = e.eventID
WHERE e.eventType = 'incident';

-- top 10 pairs of harms by lift
-- lift above 1 = together more often than expected
WITH incidentHarms AS (
    -- distinct because one harm can be listed at a few levels
    SELECT DISTINCT eh.eventID, eh.harmTypeID
    FROM eventHarms AS eh
    JOIN events AS e ON e.eventID = eh.eventID
    WHERE e.eventType = 'incident'
),
total AS (
    SELECT COUNT(DISTINCT eventID) AS N
    FROM incidentHarms
),
harmCounts AS (
    SELECT harmTypeID, COUNT(*) AS howMany
    FROM incidentHarms
    GROUP BY harmTypeID
),
pairCounts AS (
    -- < so each pair only counts once
    SELECT x.harmTypeID AS harmA, y.harmTypeID AS harmB, COUNT(*) AS nAB
    FROM incidentHarms AS x
    JOIN incidentHarms AS y ON y.eventID = x.eventID AND x.harmTypeID < y.harmTypeID
    GROUP BY x.harmTypeID, y.harmTypeID
)
SELECT ha.harmTypeName AS harm_A, hb.harmTypeName AS harm_B,
       N, a.howMany AS nA, b.howMany AS nB, nAB,
       ROUND(nAB / N, 3) AS support_AB,
       ROUND(nAB / a.howMany, 3) AS confidence_A_to_B,
       ROUND(nAB / b.howMany, 3) AS confidence_B_to_A,
       ROUND(nAB * N / (a.howMany * b.howMany), 3) AS lift_AB
FROM pairCounts AS p
JOIN harmCounts AS a ON a.harmTypeID = p.harmA
JOIN harmCounts AS b ON b.harmTypeID = p.harmB
JOIN harmTypes AS ha ON ha.harmTypeID = p.harmA
JOIN harmTypes AS hb ON hb.harmTypeID = p.harmB
CROSS JOIN total
WHERE nAB >= 5  -- 5 is just a cutoff we picked
ORDER BY nAB * N / (a.howMany * b.howMany) DESC, nAB DESC
LIMIT 10;

-- checking the top pair by hand
-- expected 50 * 18 / 186 = 4.84, actual 12, so lift = 12 / 4.84 = 2.48
SELECT COUNT(DISTINCT x.eventID) AS incidents_with_both
FROM eventHarms AS x
JOIN eventHarms AS y ON y.eventID = x.eventID
JOIN harmTypes AS hx ON hx.harmTypeID = x.harmTypeID
JOIN harmTypes AS hy ON hy.harmTypeID = y.harmTypeID
WHERE hx.harmTypeName = 'physical health/safety'
  AND hy.harmTypeName = 'physical property';
