
import json
from datetime import date
from urllib.parse import urlparse

import mysql.connector

# Framework names as stored in riskCategories.framework
FRAMEWORKS = {
    "owasp_llm": "OWASP_LLM",
    "owasp_agentic": "OWASP_AGENTIC",
    "mitre_atlas": "MITRE_ATLAS",
}

with open("data/incidents.json") as f:
    records = json.load(f)

conn = mysql.connector.connect(
    host="localhost", user="root", database="AISafetyIncidents"
)
cur = conn.cursor()

# Clear old data so the script can be rerun (children before parents)
for table in ["eventCategories", "eventSources", "events",
              "riskCategories", "sourceDocs", "riskVectors"]:
    cur.execute(f"DELETE FROM {table}")

# 1. riskVectors: one row per distinct vector
vector_ids = {}
for r in records:
    if r["vector"] not in vector_ids:
        vector_ids[r["vector"]] = len(vector_ids) + 1
for name, vid in vector_ids.items():
    cur.execute("INSERT INTO riskVectors (vectorID, vectorName) VALUES (%s, %s)",
                (vid, name))

# 2. sourceDocs: one row per distinct URL
source_ids = {}
for r in records:
    for s in r.get("sources", []):
        url = s["url"]
        if url not in source_ids:
            source_ids[url] = len(source_ids) + 1
            cur.execute(
                "INSERT INTO sourceDocs (sourceID, sourceURL, publisher, accessedOn) "
                "VALUES (%s, %s, %s, %s)",
                (source_ids[url], url, urlparse(url).netloc, date.today()),
            )

# 3. riskCategories: one row per distinct (framework, code)
category_ids = {}
for r in records:
    for key, framework in FRAMEWORKS.items():
        for code in (r.get("mappings") or {}).get(key, []):
            if (framework, code) not in category_ids:
                category_ids[(framework, code)] = len(category_ids) + 1
                cur.execute(
                    "INSERT INTO riskCategories (categoryID, framework, categoryCode) "
                    "VALUES (%s, %s, %s)",
                    (category_ids[(framework, code)], framework, code),
                )

# 4. events, plus their links to sources and categories
for r in records:
    cur.execute(
        "INSERT INTO events (eventID, reportMonth, eventName, eventType, AIRole, "
        "vectorID, channelIn, authority, channelOut, adversarial, outcome, "
        "verificationStatus, summary) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (
            r["id"],
            r["date"] + "-01",          # '2023-02' -> '2023-02-01'
            r["name"],
            r["type"],
            r["lens"],
            vector_ids[r["vector"]],
            r["channel_in"],
            r["authority"],
            r["channel_out"],
            r["adversarial"],
            r["outcome"],
            r["status"],
            r.get("summary"),
        ),
    )

    # First listed source is treated as the primary one
    for i, s in enumerate(r.get("sources", [])):
        cur.execute(
            "INSERT IGNORE INTO eventSources (eventID, sourceID, isPrimary) "
            "VALUES (%s, %s, %s)",
            (r["id"], source_ids[s["url"]], i == 0),
        )

    for key, framework in FRAMEWORKS.items():
        for code in (r.get("mappings") or {}).get(key, []):
            cur.execute(
                "INSERT IGNORE INTO eventCategories (eventID, categoryID) "
                "VALUES (%s, %s)",
                (r["id"], category_ids[(framework, code)]),
            )

conn.commit()
print(len(vector_ids), "vectors,", len(source_ids), "sources,",
      len(category_ids), "categories,", len(records), "events loaded")

cur.close()
conn.close()