CREATE DATABASE IF NOT EXISTS AISafetyIncidents;
USE AISafetyIncidents;

-- datasets -----

CREATE TABLE datasets (
    datasetID INTEGER PRIMARY KEY,  -- e.g. 2
    datasetName VARCHAR(100) NOT NULL UNIQUE,  -- e.g. 'AI Incident Database'
    datasetURL VARCHAR(500) NOT NULL,  -- e.g. 'https://incidentdatabase.ai/research/snapshots/'
    snapshotDate DATE NOT NULL,  -- e.g. '2026-12-21'
    license VARCHAR(40) NOT NULL  -- e.g. 'CC BY-SA 4.0'
);

-- events -----

-- main table, everything links back to this
CREATE TABLE events (
    eventID VARCHAR(12) PRIMARY KEY,  -- e.g. '001' or 'AIID-23'
    eventName VARCHAR(255) NOT NULL,  -- e.g. 'Bing Chat "Sydney" system prompt leak'
    eventType VARCHAR(32) NOT NULL,  -- e.g. 'incident'
    incidentDate DATE,  -- e.g. '2023-02-08', when it happened
    reportMonth DATE,  -- e.g. '2023-02-01', when it got reported
    summary TEXT,  -- e.g. 'Prompt injection exposed hidden rules and codename; ...'
    CHECK (eventType IN ('incident', 'vulnerability-disclosure', 'threat-report'))
);

CREATE TABLE riskVectors (
    vectorID INTEGER PRIMARY KEY,  -- e.g. 1
    vectorName VARCHAR(60) NOT NULL UNIQUE  -- e.g. 'extraction'
);

-- only our original 88 events have this
CREATE TABLE securityDetails (
    eventID VARCHAR(12) PRIMARY KEY,  -- e.g. '001'
    vectorID INTEGER NOT NULL,  -- e.g. 1
    AIRole VARCHAR(16) NOT NULL,  -- e.g. 'target'
    channelIn VARCHAR(60) NOT NULL,  -- e.g. 'chat message'
    authority VARCHAR(40) NOT NULL,  -- e.g. 'read-only'
    channelOut VARCHAR(40) NOT NULL,  -- e.g. 'disclosure-only'
    adversarial BOOLEAN NOT NULL,  -- e.g. true
    outcome VARCHAR(40) NOT NULL,  -- e.g. 'information-disclosure'
    verificationStatus VARCHAR(20) NOT NULL,  -- e.g. 'confirmed'
    CHECK (AIRole IN ('weapon', 'target', 'surface')),
    CHECK (verificationStatus IN ('confirmed', 'reported', 'disputed')),
    FOREIGN KEY (eventID) REFERENCES events(eventID),
    FOREIGN KEY (vectorID) REFERENCES riskVectors(vectorID)
);

-- only the aiid events have this, labeled by an ai not a person
CREATE TABLE causalDetails (
    eventID VARCHAR(12) PRIMARY KEY,  -- e.g. 'AIID-23'
    responsibleEntity VARCHAR(10) NOT NULL,  -- e.g. 'AI'
    intent VARCHAR(15) NOT NULL,  -- e.g. 'Unintentional'
    timing VARCHAR(20) NOT NULL,  -- e.g. 'Post-deployment'
    classifierVersion VARCHAR(20),  -- e.g. 'aiid.v2'
    CHECK (responsibleEntity IN ('Human', 'AI', 'Other')),
    CHECK (intent IN ('Intentional', 'Unintentional', 'Other')),
    CHECK (timing IN ('Pre-deployment', 'Post-deployment', 'Other')),
    FOREIGN KEY (eventID) REFERENCES events(eventID)
);

-- where each event came from
CREATE TABLE eventDatasets (
    datasetID INTEGER NOT NULL,  -- e.g. 2
    originalEventID VARCHAR(12) NOT NULL,  -- e.g. '473'
    eventID VARCHAR(12) NOT NULL,  -- e.g. '001'
    PRIMARY KEY (datasetID, originalEventID),
    FOREIGN KEY (datasetID) REFERENCES datasets(datasetID),
    FOREIGN KEY (eventID) REFERENCES events(eventID)
);

-- evidence -----

CREATE TABLE sourceDocs (
    sourceID INTEGER PRIMARY KEY,  -- e.g. 1
    sourceURL VARCHAR(700) NOT NULL UNIQUE,  -- e.g. 'https://www.theverge.com/23599441/microsoft-bing-ai-sydney-secret-rules'
    sourceTitle VARCHAR(500),  -- e.g. 'Staying ahead of threat actors in the age of AI'
    publisher VARCHAR(255) NOT NULL,  -- e.g. 'theverge.com'
    publicationDate DATE,  -- e.g. '2023-02-10'
    accessedOn DATE  -- e.g. '2026-10-03'
);

CREATE TABLE eventSources (
    eventID VARCHAR(12) NOT NULL,  -- e.g. '001'
    sourceID INTEGER NOT NULL,  -- e.g. 1
    isPrimary BOOLEAN,  -- e.g. true
    PRIMARY KEY (eventID, sourceID),
    FOREIGN KEY (eventID) REFERENCES events(eventID),
    FOREIGN KEY (sourceID) REFERENCES sourceDocs(sourceID)
);

-- entities -----

-- companies, people, ai systems, etc
CREATE TABLE entities (
    entityID INTEGER PRIMARY KEY,  -- e.g. 1
    entityName VARCHAR(255) NOT NULL UNIQUE  -- e.g. 'Microsoft'
);

-- same company can be the developer and the deployer
CREATE TABLE eventEntities (
    eventID VARCHAR(12) NOT NULL,  -- e.g. '001'
    entityID INTEGER NOT NULL,  -- e.g. 1
    involvementRole VARCHAR(20) NOT NULL,  -- e.g. 'developer'
    PRIMARY KEY (eventID, entityID, involvementRole),
    CHECK (involvementRole IN ('developer', 'deployer', 'harmed-party', 'implicated-system',
                               'affected-vendor', 'affected-product', 'affected-framework')),
    FOREIGN KEY (eventID) REFERENCES events(eventID),
    FOREIGN KEY (entityID) REFERENCES entities(entityID)
);

-- risk categories -----

CREATE TABLE riskCategories (
    categoryID INTEGER PRIMARY KEY,  -- e.g. 1
    framework VARCHAR(24) NOT NULL,  -- e.g. 'OWASP_LLM'
    categoryCode VARCHAR(32) NOT NULL,  -- e.g. 'LLM01'
    categoryName VARCHAR(150),  -- e.g. 'Prompt Injection'
    parentCategoryID INTEGER,  -- e.g. 62, for mit subcategories
    UNIQUE (framework, categoryCode),
    FOREIGN KEY (parentCategoryID) REFERENCES riskCategories(categoryID)
);

CREATE TABLE eventCategories (
    eventID VARCHAR(12) NOT NULL,  -- e.g. '001'
    categoryID INTEGER NOT NULL,  -- e.g. 1
    isPrimary BOOLEAN,  -- e.g. true, mit only
    PRIMARY KEY (eventID, categoryID),
    FOREIGN KEY (eventID) REFERENCES events(eventID),
    FOREIGN KEY (categoryID) REFERENCES riskCategories(categoryID)
);

-- harms, only 186 events have these -----

CREATE TABLE harmTypes (
    harmTypeID INTEGER PRIMARY KEY,  -- e.g. 1
    harmTypeName VARCHAR(100) NOT NULL UNIQUE  -- e.g. 'financial loss'
);

-- same harm can show up at different levels
CREATE TABLE eventHarms (
    eventID VARCHAR(12) NOT NULL,  -- e.g. 'AIID-23'
    harmTypeID INTEGER NOT NULL,  -- e.g. 1
    harmLevel VARCHAR(60) NOT NULL,  -- e.g. 'AI tangible harm event'
    PRIMARY KEY (eventID, harmTypeID, harmLevel),
    FOREIGN KEY (eventID) REFERENCES events(eventID),
    FOREIGN KEY (harmTypeID) REFERENCES harmTypes(harmTypeID)
);
