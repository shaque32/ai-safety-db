USE AISafetyIncidents;

-- association rules: harm types recorded together in the same incident
-- absent harms ('not applicable', blank) already skipped by load_aiid.py
-- no eventHarms row = unknown, not harm-free, so left out of the population

-- m1. incidents with at least one recorded harm, out of all incidents
SELECT COUNT(DISTINCT eh.eventID) AS eligible_incidents,
       COUNT(DISTINCT e.eventID) AS all_incidents
FROM events AS e
LEFT JOIN eventHarms AS eh ON eh.eventID = e.eventID
WHERE e.eventType = 'incident';

-- m2. top 10 harm pairs by lift
-- support = nAB / N, confidence a to b = nAB / nA, lift = nAB * N / (nA * nB)
-- minimum of 5 shared incidents: exploratory cutoff, not a significance test
WITH incidentHarms AS (
    -- one row per incident and harm type, whatever the number of harm levels
    SELECT DISTINCT e.eventID, h.harmTypeID, h.harmTypeName
    FROM events AS e
    JOIN eventHarms AS eh ON eh.eventID = e.eventID
    JOIN harmTypes AS h ON h.harmTypeID = eh.harmTypeID
    WHERE e.eventType = 'incident'
),
total AS (
    -- single-harm incidents included
    SELECT COUNT(DISTINCT eventID) AS N
    FROM incidentHarms
),
harmCounts AS (
    SELECT harmTypeID, harmTypeName, COUNT(*) AS n
    FROM incidentHarms
    GROUP BY harmTypeID, harmTypeName
),
pairCounts AS (
    -- < avoids self-pairs and reversed duplicates
    SELECT A.harmTypeID AS harmA, B.harmTypeID AS harmB, COUNT(*) AS nAB
    FROM incidentHarms AS A
    JOIN incidentHarms AS B ON B.eventID = A.eventID AND A.harmTypeID < B.harmTypeID
    GROUP BY A.harmTypeID, B.harmTypeID
),
metrics AS (
    -- 1.0000000000 keeps extra decimals in the division
    SELECT a.harmTypeName AS harm_A, b.harmTypeName AS harm_B,
           t.N, a.n AS nA, b.n AS nB, p.nAB,
           1.0000000000 * p.nAB / NULLIF(t.N, 0) AS support,
           1.0000000000 * p.nAB / NULLIF(a.n, 0) AS confAB,
           1.0000000000 * p.nAB / NULLIF(b.n, 0) AS confBA,
           1.0000000000 * p.nAB * t.N / NULLIF(a.n * b.n, 0) AS lift
    FROM pairCounts AS p
    JOIN harmCounts AS a ON a.harmTypeID = p.harmA
    JOIN harmCounts AS b ON b.harmTypeID = p.harmB
    CROSS JOIN total AS t
)
SELECT harm_A, harm_B, N, nA, nB, nAB,
       ROUND(support, 3) AS support_AB,
       ROUND(confAB, 3) AS confidence_A_to_B,
       ROUND(confBA, 3) AS confidence_B_to_A,
       ROUND(lift, 3) AS lift_AB
FROM metrics
WHERE nAB >= 5
ORDER BY lift DESC, nAB DESC
LIMIT 10;

-- m3. separate recount of the top pair, straight from eventHarms
-- expected count = nA * nB / N, lift = observed / expected
SELECT nAB AS observed, nA, nB, N,
       ROUND(1.0000000000 * nA * nB / NULLIF(N, 0), 3) AS expected,
       ROUND(1.0000000000 * nAB * N / NULLIF(nA * nB, 0), 3) AS lift_AB
FROM (
    SELECT
        (SELECT COUNT(DISTINCT x.eventID)
         FROM eventHarms AS x
         JOIN eventHarms AS y ON y.eventID = x.eventID
         JOIN harmTypes AS hx ON hx.harmTypeID = x.harmTypeID
         JOIN harmTypes AS hy ON hy.harmTypeID = y.harmTypeID
         WHERE hx.harmTypeName = 'physical health/safety'
           AND hy.harmTypeName = 'physical property') AS nAB,
        (SELECT COUNT(DISTINCT eh.eventID) FROM eventHarms AS eh
         JOIN harmTypes AS h ON h.harmTypeID = eh.harmTypeID
         WHERE h.harmTypeName = 'physical health/safety') AS nA,
        (SELECT COUNT(DISTINCT eh.eventID) FROM eventHarms AS eh
         JOIN harmTypes AS h ON h.harmTypeID = eh.harmTypeID
         WHERE h.harmTypeName = 'physical property') AS nB,
        (SELECT COUNT(DISTINCT eventID) FROM eventHarms) AS N
) AS recount;
