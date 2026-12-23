# streamlit dashboard for our ai safety database
# run with: streamlit run app.py

import os

import mysql.connector
import pandas as pd
import streamlit as st


# sends a select to mysql, gives back a dataframe
def run_query(query, params=()):
    conn = mysql.connector.connect(
        host=os.environ.get("MYSQL_HOST", "localhost"),
        user=os.environ.get("MYSQL_USER", "root"),
        password=os.environ.get("MYSQL_PASSWORD", ""),
        database=os.environ.get("MYSQL_DATABASE", "AISafetyIncidents"),
        use_pure=True,  # crashes with two tabs open without this
    )
    cursor = conn.cursor()
    cursor.execute(query, params)
    rows = cursor.fetchall()
    columns = cursor.column_names
    cursor.close()
    conn.close()
    return pd.DataFrame(rows, columns=columns)


# table with clickable links, or a message if nothing came back
def show_table(result):
    if result.empty:
        st.write("No information available.")
    else:
        st.dataframe(result, hide_index=True,
                     column_config={"sourceURL": st.column_config.LinkColumn()})


# questions for the sql analysis page, copied from queries.sql
queries = {
    "How many events are there of each type?": """
SELECT eventType, COUNT(*) AS event_count
FROM events
GROUP BY eventType
ORDER BY event_count DESC
""",
    "How many incidents happened each year?": """
SELECT YEAR(COALESCE(reportMonth, incidentDate)) AS event_year, COUNT(*) AS incident_count
FROM events
WHERE eventType = 'incident'
GROUP BY event_year
ORDER BY event_year
""",
    "Which attack vectors are most common in confirmed incidents?": """
SELECT v.vectorName, COUNT(*) AS incident_count
FROM confirmedIncidents AS e
JOIN riskVectors AS v ON v.vectorID = e.vectorID
GROUP BY v.vectorName
ORDER BY incident_count DESC
""",
    "What are the most common outcomes for each AI role?": """
SELECT AIRole, outcome, COUNT(*) AS event_count
FROM securityDetails
GROUP BY AIRole, outcome
ORDER BY AIRole, event_count DESC
""",
    "Which confirmed incidents destroyed data using database access?": """
SELECT e.eventID, e.eventName, s.sourceURL
FROM confirmedIncidents AS e
JOIN eventSources AS es ON es.eventID = e.eventID
JOIN sourceDocs AS s ON s.sourceID = es.sourceID
WHERE e.authority = 'database' AND e.outcome = 'data-destruction'
ORDER BY e.reportMonth DESC
""",
    "Which input channels are most common in vulnerability disclosures?": """
SELECT sd.channelIn, COUNT(*) AS disclosure_count
FROM events AS e
JOIN securityDetails AS sd ON sd.eventID = e.eventID
WHERE e.eventType = 'vulnerability-disclosure'
GROUP BY sd.channelIn
ORDER BY disclosure_count DESC
""",
    "Which attack vectors are adversarial and which are not?": """
SELECT v.vectorName,
       SUM(sd.adversarial = TRUE)  AS adversarial_count,
       SUM(sd.adversarial = FALSE) AS non_adversarial_count
FROM securityDetails AS sd
JOIN riskVectors AS v ON v.vectorID = sd.vectorID
GROUP BY v.vectorName
ORDER BY v.vectorName
""",
    "Which attack vectors lead to data exfiltration in confirmed incidents?": """
SELECT v.vectorName, COUNT(*) AS exfil_count
FROM confirmedIncidents AS e
JOIN riskVectors AS v ON v.vectorID = e.vectorID
WHERE e.outcome = 'data-exfiltration'
GROUP BY v.vectorName
ORDER BY exfil_count DESC
""",
    "What happens in confirmed incidents with shell access?": """
SELECT outcome, COUNT(*) AS incident_count
FROM confirmedIncidents
WHERE authority = 'shell/exec'
GROUP BY outcome
ORDER BY incident_count DESC
""",
    "What authority do AI systems have in indirect prompt injection events?": """
SELECT sd.authority, COUNT(*) AS event_count
FROM securityDetails AS sd
JOIN riskVectors AS v ON v.vectorID = sd.vectorID
WHERE v.vectorName = 'indirect-injection'
GROUP BY sd.authority
ORDER BY event_count DESC
""",
    "Which OWASP Agentic categories are most common in confirmed incidents?": """
SELECT c.categoryCode, COUNT(DISTINCT e.eventID) AS incident_count
FROM confirmedIncidents AS e
JOIN eventCategories AS ec ON ec.eventID = e.eventID
JOIN riskCategories AS c ON c.categoryID = ec.categoryID
WHERE c.framework = 'OWASP_AGENTIC'
GROUP BY c.categoryCode
ORDER BY incident_count DESC
""",
    "Which OWASP LLM categories are linked to data exfiltration?": """
SELECT c.categoryCode, COUNT(DISTINCT sd.eventID) AS event_count
FROM securityDetails AS sd
JOIN eventCategories AS ec ON ec.eventID = sd.eventID
JOIN riskCategories AS c ON c.categoryID = ec.categoryID
WHERE c.framework = 'OWASP_LLM' AND sd.outcome = 'data-exfiltration'
GROUP BY c.categoryCode
ORDER BY event_count DESC
""",
    "Which events have more than one evidence source?": """
SELECT eventID, eventName, source_count
FROM eventSourceCounts
WHERE source_count > 1
ORDER BY source_count DESC
""",
    "Which original events have no OWASP or MITRE ATLAS category?": """
SELECT e.eventID, e.eventName, e.eventType
FROM events AS e
JOIN securityDetails AS sd ON sd.eventID = e.eventID
WHERE e.eventID NOT IN (SELECT ec.eventID FROM eventCategories AS ec
                        JOIN riskCategories AS c ON c.categoryID = ec.categoryID
                        WHERE c.framework <> 'MIT_AI_RISK')
""",
    "Which events have both an OWASP LLM and an OWASP Agentic category?": """
SELECT e.eventID, e.eventName
FROM events AS e
WHERE e.eventID IN (SELECT ec.eventID FROM eventCategories AS ec
                    JOIN riskCategories AS c ON c.categoryID = ec.categoryID
                    WHERE c.framework = 'OWASP_LLM')
  AND e.eventID IN (SELECT ec.eventID FROM eventCategories AS ec
                    JOIN riskCategories AS c ON c.categoryID = ec.categoryID
                    WHERE c.framework = 'OWASP_AGENTIC')
ORDER BY e.eventID
""",
    "How many events use each attack vector?": """
SELECT vectorName, event_count
FROM vectorSummary
ORDER BY event_count DESC
""",
}

# from dataMining.sql
harm_pairs_query = """
WITH incidentHarms AS (
    SELECT DISTINCT e.eventID, h.harmTypeID, h.harmTypeName
    FROM events AS e
    JOIN eventHarms AS eh ON eh.eventID = e.eventID
    JOIN harmTypes AS h ON h.harmTypeID = eh.harmTypeID
    WHERE e.eventType = 'incident'
),
total AS (
    SELECT COUNT(DISTINCT eventID) AS N
    FROM incidentHarms
),
harmCounts AS (
    SELECT harmTypeID, harmTypeName, COUNT(*) AS n
    FROM incidentHarms
    GROUP BY harmTypeID, harmTypeName
),
pairCounts AS (
    SELECT A.harmTypeID AS harmA, B.harmTypeID AS harmB, COUNT(*) AS nAB
    FROM incidentHarms AS A
    JOIN incidentHarms AS B ON B.eventID = A.eventID AND A.harmTypeID < B.harmTypeID
    GROUP BY A.harmTypeID, B.harmTypeID
),
metrics AS (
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
LIMIT 10
"""

# sidebar
st.set_page_config(page_title="AI Safety Incidents", layout="wide")

page = st.sidebar.radio("Navigation", [
    "Overview",
    "Incident Explorer",
    "Incident Details",
    "SQL Analysis",
])

if page == "Overview":
    st.title("AI Safety Incident Intelligence System")
    st.write("A relational database of publicly reported AI incidents, vulnerability disclosures "
             "and threat reports, combined from two public datasets.")

    events = run_query("SELECT COUNT(*) AS total FROM events")
    entities = run_query("SELECT COUNT(*) AS total FROM entities")
    documents = run_query("SELECT COUNT(*) AS total FROM sourceDocs")
    categories = run_query("SELECT COUNT(*) AS total FROM riskCategories")

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total events", events["total"][0])
    col2.metric("Total entities", entities["total"][0])
    col3.metric("Total evidence documents", documents["total"][0])
    col4.metric("Total risk categories", categories["total"][0])

    st.divider()

    st.subheader("Incidents by year")
    st.caption("Number of incidents per year, by report month or by incident date if there is no "
               "report month. Years with no incidents are not shown.")
    years = run_query("""
        SELECT CAST(YEAR(COALESCE(reportMonth, incidentDate)) AS CHAR) AS event_year,
               COUNT(*) AS incidents
        FROM events
        WHERE eventType = 'incident'
        GROUP BY event_year
        ORDER BY event_year
    """)
    st.bar_chart(years, x="event_year", y="incidents", x_label="Year", y_label="Incidents")

    st.subheader("Events by event type")
    st.caption("Number of events of each type.")
    types = run_query("""
        SELECT eventType, COUNT(*) AS events
        FROM events
        GROUP BY eventType
        ORDER BY events DESC
    """)
    st.bar_chart(types, x="eventType", y="events", x_label="Event type", y_label="Events",
                 sort=False)

    st.subheader("Most common documented harm types")
    st.caption("Number of different events with each harm type. Most events have no harm "
               "annotations, which means unknown, not harmless.")
    harms = run_query("""
        SELECT h.harmTypeName, COUNT(DISTINCT eh.eventID) AS events
        FROM harmTypes AS h
        JOIN eventHarms AS eh ON eh.harmTypeID = h.harmTypeID
        GROUP BY h.harmTypeName
        ORDER BY events DESC
    """)
    st.bar_chart(harms, x="harmTypeName", y="events", x_label="Harm type", y_label="Events",
                 horizontal=True, sort=False)
    # chart cuts off the long names, so the table too
    show_table(harms)

elif page == "Incident Explorer":
    st.title("Incident Explorer")

    types = run_query("SELECT DISTINCT eventType FROM events ORDER BY eventType")
    years = run_query("""
        SELECT DISTINCT YEAR(COALESCE(reportMonth, incidentDate)) AS event_year
        FROM events
        ORDER BY event_year DESC
    """)
    datasets = run_query("SELECT DISTINCT datasetName FROM datasets ORDER BY datasetName")

    search = st.text_input("Search event names")
    col1, col2, col3 = st.columns(3)
    event_type = col1.selectbox("Event type", ["All"] + types["eventType"].tolist())
    year = col2.selectbox("Year", ["All"] + years["event_year"].tolist())
    dataset = col3.selectbox("Dataset", ["All"] + datasets["datasetName"].tolist())

    query = """
        SELECT eventID, eventName, eventType, incidentDate, LEFT(reportMonth, 7) AS reportMonth
        FROM events
        WHERE 1=1
    """
    params = []

    if search:
        query += " AND eventName LIKE %s"
        params.append("%" + search + "%")

    if event_type != "All":
        query += " AND eventType = %s"
        params.append(event_type)

    if year != "All":
        query += " AND YEAR(COALESCE(reportMonth, incidentDate)) = %s"
        params.append(year)

    if dataset != "All":
        # in instead of a join so events don't show up twice
        query += """ AND eventID IN (SELECT ed.eventID
                                     FROM eventDatasets AS ed
                                     JOIN datasets AS d ON d.datasetID = ed.datasetID
                                     WHERE d.datasetName = %s)"""
        params.append(dataset)

    query += " ORDER BY eventID"
    result = run_query(query, params)
    st.write("Matching events:", len(result))
    show_table(result)

elif page == "Incident Details":
    st.title("Incident Details")

    choices = run_query("""
        SELECT CONCAT(eventID, ' - ', eventName) AS label
        FROM events
        ORDER BY eventID
    """)
    choice = st.selectbox("Select an event (type to search)", choices["label"].tolist())
    event_id = choice.split(" - ")[0]  # just the id part

    st.header("Event Information")
    info = run_query("""
        SELECT eventID, eventName, eventType, incidentDate,
               LEFT(reportMonth, 7) AS reportMonth, summary
        FROM events
        WHERE eventID = %s
    """, [event_id])
    # st.text because st.write messes up dollar signs
    st.text(info["eventName"][0])
    st.text(info["summary"][0])
    show_table(info[["eventID", "eventType", "incidentDate", "reportMonth"]])

    st.header("Associated Entities")
    st.caption("Roles are as alleged in the source reports.")
    show_table(run_query("""
        SELECT en.entityName, ee.involvementRole
        FROM eventEntities AS ee
        JOIN entities AS en ON en.entityID = ee.entityID
        WHERE ee.eventID = %s
        ORDER BY ee.involvementRole, en.entityName
    """, [event_id]))

    st.header("Supporting Evidence")
    show_table(run_query("""
        SELECT s.sourceTitle, s.publisher, s.publicationDate, s.sourceURL
        FROM eventSources AS es
        JOIN sourceDocs AS s ON s.sourceID = es.sourceID
        WHERE es.eventID = %s
        ORDER BY s.publicationDate
    """, [event_id]))

    st.header("Risk Classifications")
    show_table(run_query("""
        SELECT c.framework, c.categoryCode, c.categoryName
        FROM eventCategories AS ec
        JOIN riskCategories AS c ON c.categoryID = ec.categoryID
        WHERE ec.eventID = %s
        ORDER BY c.framework, c.categoryCode
    """, [event_id]))

    st.header("Documented Harms")
    show_table(run_query("""
        SELECT h.harmTypeName, eh.harmLevel
        FROM eventHarms AS eh
        JOIN harmTypes AS h ON h.harmTypeID = eh.harmTypeID
        WHERE eh.eventID = %s
        ORDER BY h.harmTypeName, eh.harmLevel
    """, [event_id]))

    st.header("Technical Security Details")
    show_table(run_query("""
        SELECT v.vectorName, sd.AIRole, sd.channelIn, sd.authority, sd.channelOut,
               sd.outcome, sd.verificationStatus
        FROM securityDetails AS sd
        JOIN riskVectors AS v ON v.vectorID = sd.vectorID
        WHERE sd.eventID = %s
    """, [event_id]))

    st.header("Causal Details")
    st.caption("Labels come from an automated classifier, not from human review.")
    show_table(run_query("""
        SELECT responsibleEntity, intent, timing
        FROM causalDetails
        WHERE eventID = %s
    """, [event_id]))

    st.header("Dataset Information")
    show_table(run_query("""
        SELECT d.datasetName, ed.originalEventID, d.snapshotDate, d.license
        FROM eventDatasets AS ed
        JOIN datasets AS d ON d.datasetID = ed.datasetID
        WHERE ed.eventID = %s
        ORDER BY d.datasetName, ed.originalEventID
    """, [event_id]))

elif page == "SQL Analysis":
    st.title("SQL Analysis")

    question = st.selectbox("Select a research question", list(queries))
    show_table(run_query(queries[question]))
    with st.expander("View SQL"):
        st.code(queries[question], language="sql")

    st.divider()

    st.header("Data Mining: Which harms occur together?")
    st.write("Pairs of harm types recorded in the same incident. A lift above 1 means the pair "
             "occurs together more often than expected if the two harms were unrelated.")
    # st.table wraps the long names so all the columns fit
    st.table(run_query(harm_pairs_query), hide_index=True)
    st.caption("Only pairs with at least 5 shared incidents, which is an exploratory cutoff. "
               "Lift does not show that one harm causes another.")
    with st.expander("View data mining SQL"):
        st.code(harm_pairs_query, language="sql")
