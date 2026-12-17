import json
import mysql.connector

#read dataset
with open("data/incidents.json") as f:
    records = json.load(f)

#connect to db
conn = mysql.connector.connect(
    host="localhost",
    user="root",
    database="AISafetyIncidents",
)
cur = conn.cursor()

print(len(records), "records loaded from JSON")

cur.close()
conn.close()