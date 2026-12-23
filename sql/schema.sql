CREATE DATABASE IF NOT EXISTS AISafetyIncidents;
USE AISafetyIncidents;

-- datasets --

CREATE TABLE datasets (
    datasetID INTEGER PRIMARY KEY,  -- ex 2
    datasetName VARCHAR(100) NOT NULL UNIQUE,  -- ex 'AI Incident Database'
    datasetURL VARCHAR(500) NOT NULL,  -- ex 'https://incidentdatabase.ai/research/snapshots/'
    snapshotDate DATE NOT NULL,  -- ex '2026-12-21'
    license VARCHAR(40) NOT NULL  -- ex 'CC BY-SA 4.0'
);

-- events ---
-- main table everything links back to this
CREATE TABLE events (
    eventID VARCHAR(12) PRIMARY KEY,  -- ex '001' or 'AIID-23'
    eventName VARCHAR(255) NOT NULL,  -- ex 'Bing Chat "Sydney" system prompt leak'
    eventType VARCHAR(32) NOT NULL,  -- ex 'incident'
    incidentDate DATE,  -- ex '2023-02-08' when it happened
    reportMonth DATE,  -- ex '2023-02-01' when it got reported
    summary TEXT,  -- ex 'Prompt injection exposed hidden rules and codenam...'
    CHECK (eventType IN ('incident', 'vulnerability-disclosure', 'threat-report'))
);

CREATE TABLE riskVectors (
    vectorID INTEGER PRIMARY KEY,  -- ex 1
    vectorName VARCHAR(60) NOT NULL UNIQUE  -- ex 'extraction'
);

-- only our original 88 events have this
CREATE TABLE securityDetails (
    eventID VARCHAR(12) PRIMARY KEY,  -- ex '001'
    vectorID INTEGER NOT NULL,  -- ex 1
    AIRole VARCHAR(16) NOT NULL,  -- ex 'target'
    channelIn VARCHAR(60) NOT NULL,  -- ex 'chat message'
    authority VARCHAR(40) NOT NULL,  -- ex 'read-only'
    channelOut VARCHAR(40) NOT NULL,  -- ex 'disclosure-only'
    adversarial BOOLEAN NOT NULL,  -- ex true
    outcome VARCHAR(40) NOT NULL,  -- ex 'information-disclosure'
    verificationStatus VARCHAR(20) NOT NULL,  -- ex 'confirmed'
    CHECK (AIRole IN ('weapon', 'target', 'surface')),
    CHECK (verificationStatus IN ('confirmed', 'reported', 'disputed')),
    FOREIGN KEY (eventID) REFERENCES events(eventID),
    FOREIGN KEY (vectorID) REFERENCES riskVectors(vectorID)
);

-- only the aiid events have this
CREATE TABLE causalDetails (
    eventID VARCHAR(12) PRIMARY KEY,  -- ex 'AIID-23'
    responsibleEntity VARCHAR(10) NOT NULL,  -- ex 'AI'
    intent VARCHAR(15) NOT NULL,  -- ex 'Unintentional'
    timing VARCHAR(20) NOT NULL,  -- ex 'Post-deployment'
    classifierVersion VARCHAR(20),  -- ex 'aiid.v2'
    CHECK (responsibleEntity IN ('Human', 'AI', 'Other')),
    CHECK (intent IN ('Intentional', 'Unintentional', 'Other')),
    CHECK (timing IN ('Pre-deployment', 'Post-deployment', 'Other')),
    FOREIGN KEY (eventID) REFERENCES events(eventID)
);

-- whered each event come from
CREATE TABLE eventDatasets (
    datasetID INTEGER NOT NULL,  -- ex 2
    originalEventID VARCHAR(12) NOT NULL,  -- ex '473'
    eventID VARCHAR(12) NOT NULL,  -- ex '001'
    PRIMARY KEY (datasetID, originalEventID),
    FOREIGN KEY (datasetID) REFERENCES datasets(datasetID),
    FOREIGN KEY (eventID) REFERENCES events(eventID)
);

-- evidence -----

CREATE TABLE sourceDocs (
    sourceID INTEGER PRIMARY KEY,  -- ex 1
    sourceURL VARCHAR(700) NOT NULL UNIQUE,  -- ex 'https://www.theverge.com/23599441/microsoft-bing-ai-sydney-secret-rules'
    sourceTitle VARCHAR(500),  -- ex 'stayin ahead of threat actors in the age of AI'
    publisher VARCHAR(255) NOT NULL,  -- ex 'theverge.com'
    publicationDate DATE,  -- ex '2023-02-10'
    accessedOn DATE  -- ex '2026-10-03'
);

CREATE TABLE eventSources (
    eventID VARCHAR(12) NOT NULL,  -- ex '001'
    sourceID INTEGER NOT NULL,  -- ex 1
    isPrimary BOOLEAN,  -- ex true
    PRIMARY KEY (eventID, sourceID),
    FOREIGN KEY (eventID) REFERENCES events(eventID),
    FOREIGN KEY (sourceID) REFERENCES sourceDocs(sourceID)
);

-- entities -----
-- companies, people, ai systems etc
CREATE TABLE entities (
    entityID INTEGER PRIMARY KEY,  -- ex 1
    entityName VARCHAR(255) NOT NULL UNIQUE  -- ex 'Microsoft'
);

-- same company can be the dev and deployer
CREATE TABLE eventEntities (
    eventID VARCHAR(12) NOT NULL,  -- ex '001'
    entityID INTEGER NOT NULL,  -- ex 1
    involvementRole VARCHAR(20) NOT NULL,  -- ex 'developer'
    PRIMARY KEY (eventID, entityID, involvementRole),
    CHECK (involvementRole IN ('developer', 'deployer', 'harmed-party', 'implicated-system',
                               'affected-vendor', 'affected-product', 'affected-framework')),
    FOREIGN KEY (eventID) REFERENCES events(eventID),
    FOREIGN KEY (entityID) REFERENCES entities(entityID)
);

-- risk categories --
CREATE TABLE riskCategories (
    categoryID INTEGER PRIMARY KEY,  -- ex 1
    framework VARCHAR(24) NOT NULL,  -- ex 'OWASP_LLM'
    categoryCode VARCHAR(32) NOT NULL,  -- ex 'LLM01'
    categoryName VARCHAR(150),  -- ex 'Prompt Injection'
    parentCategoryID INTEGER,  -- ex 62 for mit subcategories
    UNIQUE (framework, categoryCode),
    FOREIGN KEY (parentCategoryID) REFERENCES riskCategories(categoryID)
);

CREATE TABLE eventCategories (
    eventID VARCHAR(12) NOT NULL,  -- ex '001'
    categoryID INTEGER NOT NULL,  -- ex 1
    isPrimary BOOLEAN,  -- ex true and  mit only
    PRIMARY KEY (eventID, categoryID),
    FOREIGN KEY (eventID) REFERENCES events(eventID),
    FOREIGN KEY (categoryID) REFERENCES riskCategories(categoryID)
);

-- harms--
CREATE TABLE harmTypes (
    harmTypeID INTEGER PRIMARY KEY,  -- ex 1
    harmTypeName VARCHAR(100) NOT NULL UNIQUE  -- ex 'financial loss'
);

-- same harm can show up at different levels
CREATE TABLE eventHarms (
    eventID VARCHAR(12) NOT NULL,  -- ex 'AIID-23'
    harmTypeID INTEGER NOT NULL,  -- ex 1
    harmLevel VARCHAR(60) NOT NULL,  -- ex 'AI tangible harm event'
    PRIMARY KEY (eventID, harmTypeID, harmLevel),
    FOREIGN KEY (eventID) REFERENCES events(eventID),
    FOREIGN KEY (harmTypeID) REFERENCES harmTypes(harmTypeID)
);
