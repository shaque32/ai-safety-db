# step 1 of 2: original 88 events
# clears every table first, aiid rows included, so load_aiid.py goes after

import json
import os
from urllib.parse import urlparse

import mysql.connector

DATASET_ID = 1

# framework names as stored in the database
FRAMEWORKS = {
    "owasp_llm": "OWASP_LLM",
    "owasp_agentic": "OWASP_AGENTIC",
    "mitre_atlas": "MITRE_ATLAS",
}

# category names from data/codebook.md, none given for mitre atlas
CATEGORY_NAMES = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution",
    "ASI06": "Memory and Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Agent Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}

# keys of the "affected" object -> stored role
AFFECTED_ROLES = {
    "vendors": "affected-vendor",
    "products": "affected-product",
    "frameworks": "affected-framework",
}

# children before parents, for the foreign keys
TABLES = ["eventHarms", "eventCategories", "eventEntities", "eventSources",
          "eventDatasets", "causalDetails", "securityDetails", "events",
          "harmTypes", "riskCategories", "entities", "sourceDocs",
          "riskVectors", "datasets"]


def load(cur, records):
    # old data cleared for reruns
    cur.execute("DELETE FROM eventCategories")
    cur.execute("DELETE FROM riskCategories WHERE parentCategoryID IS NOT NULL")
    for table in TABLES:
        cur.execute(f"DELETE FROM {table}")

    # 1. datasets, dated by the incidents.json release
    cur.execute(
        "INSERT INTO datasets (datasetID, datasetName, datasetURL, snapshotDate, license) "
        "VALUES (%s, %s, %s, %s, %s)",
        (DATASET_ID, "AI Agent Incidents",
         "https://github.com/basitalisandhu/ai-agent-incidents",
         "2026-10-04", "CC BY 4.0"),
    )

    # 2. risk vectors: one row per distinct vector
    vector_ids = {}
    for r in records:
        if r["vector"] not in vector_ids:
            vector_ids[r["vector"]] = len(vector_ids) + 1
            cur.execute("INSERT INTO riskVectors (vectorID, vectorName) VALUES (%s, %s)",
                        (vector_ids[r["vector"]], r["vector"]))

    # 3. source docs: one row per distinct url
    #    optional title and access date, null if missing
    source_ids = {}
    for r in records:
        for s in r["sources"]:
            url = s["url"]
            if url not in source_ids:
                source_ids[url] = len(source_ids) + 1
                publisher = urlparse(url).netloc.removeprefix("www.")
                cur.execute(
                    "INSERT INTO sourceDocs (sourceID, sourceURL, sourceTitle, publisher, accessedOn) "
                    "VALUES (%s, %s, %s, %s, %s)",
                    (source_ids[url], url, s.get("title"), publisher, s.get("accessed")),
                )

    # 4. risk categories: one row per distinct (framework, code)
    category_ids = {}
    for r in records:
        for key, framework in FRAMEWORKS.items():
            for code in r["mappings"][key]:
                if (framework, code) not in category_ids:
                    category_ids[(framework, code)] = len(category_ids) + 1
                    cur.execute(
                        "INSERT INTO riskCategories (categoryID, framework, categoryCode, categoryName) "
                        "VALUES (%s, %s, %s, %s)",
                        (category_ids[(framework, code)], framework, code,
                         CATEGORY_NAMES.get(code)),
                    )

    # 5. entities: one row per distinct vendor, product or framework name
    entity_ids = {}
    for r in records:
        for key in AFFECTED_ROLES:
            for name in r["affected"][key]:
                if name.lower() not in entity_ids:
                    entity_ids[name.lower()] = len(entity_ids) + 1
                    cur.execute("INSERT INTO entities (entityID, entityName) VALUES (%s, %s)",
                                (entity_ids[name.lower()], name))

    # 6. events and security details, plus links
    for r in records:
        cur.execute(
            "INSERT INTO events (eventID, eventName, eventType, reportMonth, summary) "
            "VALUES (%s, %s, %s, %s, %s)",
            (r["id"], r["name"], r["type"],
             r["date"] + "-01",          # '2023-02' -> '2023-02-01'
             r["summary"]),
        )
        cur.execute(
            "INSERT INTO securityDetails (eventID, vectorID, AIRole, channelIn, authority, "
            "channelOut, adversarial, outcome, verificationStatus) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (r["id"], vector_ids[r["vector"]], r["lens"], r["channel_in"], r["authority"],
             r["channel_out"], r["adversarial"], r["outcome"], r["status"]),
        )
        cur.execute(
            "INSERT INTO eventDatasets (datasetID, originalEventID, eventID) VALUES (%s, %s, %s)",
            (DATASET_ID, r["id"], r["id"]),
        )

        # first listed source = primary, per data/codebook.md
        for i, s in enumerate(r["sources"]):
            cur.execute(
                "INSERT INTO eventSources (eventID, sourceID, isPrimary) VALUES (%s, %s, %s)",
                (r["id"], source_ids[s["url"]], i == 0),
            )

        for key, framework in FRAMEWORKS.items():
            for code in r["mappings"][key]:
                cur.execute(
                    "INSERT INTO eventCategories (eventID, categoryID) VALUES (%s, %s)",
                    (r["id"], category_ids[(framework, code)]),
                )

        for key, role in AFFECTED_ROLES.items():
            for name in r["affected"][key]:
                cur.execute(
                    "INSERT INTO eventEntities (eventID, entityID, involvementRole) "
                    "VALUES (%s, %s, %s)",
                    (r["id"], entity_ids[name.lower()], role),
                )

    print(len(records), "events,", len(vector_ids), "vectors,", len(source_ids), "sources,",
          len(category_ids), "categories,", len(entity_ids), "entities loaded")


with open("data/incidents.json", encoding="utf-8") as f:
    records = json.load(f)

conn = mysql.connector.connect(
    host=os.environ.get("MYSQL_HOST", "localhost"),
    user=os.environ.get("MYSQL_USER", "root"),
    password=os.environ.get("MYSQL_PASSWORD", ""),
    database=os.environ.get("MYSQL_DATABASE", "AISafetyIncidents"),
)
cur = conn.cursor()

try:
    load(cur, records)
    conn.commit()
except Exception:
    conn.rollback()     # database back to its earlier state
    print("Load failed, nothing was changed")
    raise
finally:
    cur.close()
    conn.close()
