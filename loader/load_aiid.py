# step 2 of 2: ai incident database (aiid) on top of the original 88 events
# only after load.py, no original rows deleted or replaced

import json
import os

import mysql.connector

DATASET_ID = 2

# keys in aiid_incidents.json -> stored role
ENTITY_ROLES = {
    "developers": "developer",
    "deployers": "deployer",
    "harmed_parties": "harmed-party",
    "implicated_systems": "implicated-system",
}

# aiid incident number -> original event id, same event in both datasets
SAME_EVENT = {
    473: "001", 516: "002", 768: "004", 622: "010", 631: "012",
    639: "013", 634: "014", 898: "018", 955: "027", 1158: "033",
    1179: "035", 1152: "036", 1201: "038", 1210: "044", 1263: "052",
    1433: "055", 1395: "060", 1368: "062", 1680: "063", 1469: "071",
    1604: "075", 1707: "079", 1797: "080", 1799: "086", 1734: "087",
}

# csetv1 values for "no harm recorded"
NO_HARM = [None, "", "--", "not applicable"]


def read_json(name):
    with open("data/" + name, encoding="utf-8") as f:
        return json.load(f)


def load_events(cur, incidents):
    # datasets, events and original ids, returns {aiid incident number: event id}
    cur.execute(
        "INSERT INTO datasets (datasetID, datasetName, datasetURL, snapshotDate, license) "
        "VALUES (%s, %s, %s, %s, %s)",
        (DATASET_ID, "AI Incident Database",
         "https://incidentdatabase.ai/research/snapshots/", "2026-12-21", "CC BY-SA 4.0"),
    )

    event_ids = {}
    for i in incidents:
        number = i["incident_id"]
        if i["duplicate_of"] is not None:
            continue    # duplicate according to aiid
        if number in SAME_EVENT:
            # existing event, only the missing date added
            event_ids[number] = SAME_EVENT[number]
            cur.execute("UPDATE events SET incidentDate = %s WHERE eventID = %s",
                        (i["date"], event_ids[number]))
        else:
            event_ids[number] = "AIID-" + str(number)
            cur.execute(
                "INSERT INTO events (eventID, eventName, eventType, incidentDate, summary) "
                "VALUES (%s, %s, %s, %s, %s)",
                (event_ids[number], i["title"].strip(), "incident",
                 i["date"], i["description"].strip()),
            )

    # every aiid number kept, duplicates linked to the true event
    for i in incidents:
        true_number = i["duplicate_of"] or i["incident_id"]
        cur.execute(
            "INSERT INTO eventDatasets (datasetID, originalEventID, eventID) VALUES (%s, %s, %s)",
            (DATASET_ID, str(i["incident_id"]), event_ids[true_number]),
        )

    print(len(incidents), "incidents read:", len(event_ids) - len(SAME_EVENT), "new events,",
          len(SAME_EVENT), "matched to original events,",
          len(incidents) - len(event_ids), "duplicates")
    return event_ids


def load_sources(cur, incidents, reports, event_ids):
    # source docs (one row per distinct url) and event-source links
    source_ids = {}     # url -> source id, starting with documents already loaded
    cur.execute("SELECT sourceURL, sourceID FROM sourceDocs")
    for url, source_id in cur.fetchall():
        source_ids[url] = source_id
    old_count = len(source_ids)

    report_urls = {}    # aiid report number -> url
    for r in reports:
        url = r["url"]
        if not url:
            continue    # citation removed by aiid, no document to store
        report_urls[r["report_number"]] = url
        if url not in source_ids:
            source_ids[url] = len(source_ids) + 1
            accessed = r["date_downloaded"]
            if accessed < "1990":
                accessed = None     # impossible years in two reports (0026 and 1928)
            cur.execute(
                "INSERT INTO sourceDocs (sourceID, sourceURL, sourceTitle, publisher, "
                "publicationDate, accessedOn) VALUES (%s, %s, %s, %s, %s, %s)",
                (source_ids[url], url, r["title"].strip(), r["source_domain"],
                 r["date_published"], accessed),
            )

    # no primary report in aiid, so null primary flag
    cur.execute("SELECT eventID, sourceID FROM eventSources")
    links = set(cur.fetchall())
    for i in incidents:
        if i["incident_id"] not in event_ids:
            continue
        for number in i["reports"]:
            if number not in report_urls:
                continue
            link = (event_ids[i["incident_id"]], source_ids[report_urls[number]])
            if link not in links:
                links.add(link)
                cur.execute("INSERT INTO eventSources (eventID, sourceID) VALUES (%s, %s)", link)

    new_count = len(source_ids) - old_count
    print(len(reports), "reports read:", new_count, "new documents,",
          len(report_urls) - new_count, "with a URL already stored,",
          len(reports) - len(report_urls), "without a URL")


def load_entities(cur, incidents, entities, event_ids):
    # entities (one row per distinct name) and event-entity links
    names = {}          # aiid entity id -> name
    for e in entities:
        names[e["entity_id"]] = e["name"].strip()
    for e in entities:
        if e["duplicate_of"] in names:      # from aiid's own duplicate list
            names[e["entity_id"]] = names[e["duplicate_of"]]

    entity_ids = {}     # lowercase name -> entity id, starting with those already loaded
    cur.execute("SELECT entityName, entityID FROM entities")
    for name, entity_id in cur.fetchall():
        entity_ids[name.lower()] = entity_id

    links = set()
    for i in incidents:
        if i["incident_id"] not in event_ids:
            continue
        for key, role in ENTITY_ROLES.items():
            for aiid_entity in i[key]:
                name = names[aiid_entity]
                if name.lower() not in entity_ids:
                    entity_ids[name.lower()] = len(entity_ids) + 1
                    cur.execute("INSERT INTO entities (entityID, entityName) VALUES (%s, %s)",
                                (entity_ids[name.lower()], name))
                link = (event_ids[i["incident_id"]], entity_ids[name.lower()], role)
                if link not in links:
                    links.add(link)
                    cur.execute(
                        "INSERT INTO eventEntities (eventID, entityID, involvementRole) "
                        "VALUES (%s, %s, %s)", link)
    print(len(entity_ids), "entities in total,", len(links), "event-entity links added")


def load_categories(cur, mit_rows, event_ids):
    # mit risk categories, event-category links and causal details
    domains = set()
    subdomains = set()
    for c in mit_rows:
        domains.add(c["Risk Domain"])
        subdomains.add(c["Risk Subdomain"])
        subdomains.update(c["Additional Subdomains"] or [])

    # domains first, as parents of the subdomains
    cur.execute("SELECT COUNT(*) FROM riskCategories")
    old_count = cur.fetchone()[0]
    category_ids = {}   # mit code -> category id
    for label in sorted(domains) + sorted(subdomains):
        code, name = label.split(" ", 1)    # '4.3. name' -> '4.3.' and 'name'
        code = code.rstrip(".")
        parent = None
        if "." in code:
            parent = category_ids[code.split(".")[0]]   # '4' for '4.3'
        category_ids[code] = old_count + len(category_ids) + 1
        cur.execute(
            "INSERT INTO riskCategories (categoryID, framework, categoryCode, categoryName, "
            "parentCategoryID) VALUES (%s, %s, %s, %s, %s)",
            (category_ids[code], "MIT_AI_RISK", code, name, parent),
        )

    for c in mit_rows:
        if c["incident_id"] not in event_ids:
            continue
        event_id = event_ids[c["incident_id"]]
        cur.execute(
            "INSERT INTO causalDetails (eventID, responsibleEntity, intent, timing, "
            "classifierVersion) VALUES (%s, %s, %s, %s, %s)",
            (event_id, c["Entity"], c["Intent"], c["Timing"], c["Prompt Version"]),
        )
        for label in [c["Risk Subdomain"]] + (c["Additional Subdomains"] or []):
            code = label.split(" ")[0].rstrip(".")
            cur.execute(
                "INSERT INTO eventCategories (eventID, categoryID, isPrimary) VALUES (%s, %s, %s)",
                (event_id, category_ids[code], label == c["Risk Subdomain"]),
            )
    print(len(category_ids), "MIT categories added")


def load_harms(cur, cset_rows, event_ids):
    # harm types and event-harm links, only for cset-annotated incidents
    harm_ids = {}
    links = set()
    for c in cset_rows:
        if c["incident_id"] not in event_ids:
            continue
        for harm in c["harms"]:
            if harm["type"] in NO_HARM:
                continue
            if harm["type"] not in harm_ids:
                harm_ids[harm["type"]] = len(harm_ids) + 1
                cur.execute("INSERT INTO harmTypes (harmTypeID, harmTypeName) VALUES (%s, %s)",
                            (harm_ids[harm["type"]], harm["type"]))
            link = (event_ids[c["incident_id"]], harm_ids[harm["type"]], harm["level"])
            if link not in links:
                links.add(link)
                cur.execute(
                    "INSERT INTO eventHarms (eventID, harmTypeID, harmLevel) VALUES (%s, %s, %s)",
                    link)
    print(len(harm_ids), "harm types,", len(links), "event-harm links added")


incidents = read_json("aiid_incidents.json")
reports = read_json("aiid_reports.json")
entities = read_json("aiid_entities.json")
classifications = read_json("aiid_classifications.json")
mit_rows = [c for c in classifications if c["namespace"] == "MIT"]
cset_rows = [c for c in classifications if c["namespace"] == "CSETv1"]

conn = mysql.connector.connect(
    host=os.environ.get("MYSQL_HOST", "localhost"),
    user=os.environ.get("MYSQL_USER", "root"),
    password=os.environ.get("MYSQL_PASSWORD", ""),
    database=os.environ.get("MYSQL_DATABASE", "AISafetyIncidents"),
)
cur = conn.cursor()

try:
    cur.execute("SELECT datasetID FROM datasets")
    loaded = [row[0] for row in cur.fetchall()]
    if 1 not in loaded:
        print("Run loader/load.py first")
    elif DATASET_ID in loaded:
        print("AIID is already loaded, nothing to do (run loader/load.py to start over)")
    else:
        event_ids = load_events(cur, incidents)
        load_sources(cur, incidents, reports, event_ids)
        load_entities(cur, incidents, entities, event_ids)
        load_categories(cur, mit_rows, event_ids)
        load_harms(cur, cset_rows, event_ids)
        conn.commit()
except Exception:
    conn.rollback()     # database back to its earlier state
    print("Load failed, nothing was changed")
    raise
finally:
    cur.close()
    conn.close()
