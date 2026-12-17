CREATE DATABASE IF NOT EXISTS AISafetyIncidents;
USE AISafetyIncidents;

CREATE TABLE riskVectors (
    vectorID INTEGER PRIMARY KEY,  -- e.g. 1
    vectorName VARCHAR(60) NOT NULL UNIQUE  -- e.g. 'extraction'
);

CREATE TABLE events (
    eventID VARCHAR(12) PRIMARY KEY,  -- e.g. '001'
    reportMonth DATE NOT NULL,  -- e.g. '2023-02-01'
    eventName VARCHAR(255) NOT NULL,  -- e.g. 'Bing Chat "Sydney" system prompt leak'
    eventType VARCHAR(32) NOT NULL,  -- e.g. 'incident'
    AIRole VARCHAR(16) NOT NULL,  -- e.g. 'target'
    vectorID INTEGER NOT NULL,  -- e.g. 1
    channelIn VARCHAR(60) NOT NULL,  -- e.g. 'chat message'
    authority VARCHAR(40) NOT NULL,  -- e.g. 'read-only'
    channelOut VARCHAR(40) NOT NULL,  -- e.g. 'disclosure-only'
    adversarial BOOLEAN NOT NULL,  -- e.g. TRUE
    outcome VARCHAR(40) NOT NULL,  -- e.g. 'information-disclosure'
    verificationStatus VARCHAR(20) NOT NULL,  -- e.g. 'confirmed'
    summary TEXT,  -- e.g. 'Prompt injection exposed hidden rules and codename; ...'
    CHECK (eventType IN ('incident', 'vulnerability-disclosure', 'threat-report')),
    CHECK (verificationStatus IN ('confirmed', 'reported', 'disputed')),
    FOREIGN KEY (vectorID) REFERENCES riskVectors(vectorID)
);

CREATE TABLE sourceDocs (
    sourceID INTEGER PRIMARY KEY,  -- e.g. 1
    sourceURL VARCHAR(1000) NOT NULL,  -- e.g. 'https://www.theverge.com/23599441/microsoft-bing-ai-sydney-secret-rules'
    sourceTitle VARCHAR(255),  -- e.g. NULL (not in dataset)
    publisher VARCHAR(255),  -- e.g. 'The Verge'
    accessedOn DATE  -- e.g. NULL (not in dataset)
);

CREATE TABLE eventSources (
    eventID VARCHAR(12) NOT NULL,  -- e.g. '001'
    sourceID INTEGER NOT NULL,  -- e.g. 1
    isPrimary BOOLEAN NOT NULL DEFAULT FALSE,  -- e.g. TRUE
    PRIMARY KEY (eventID, sourceID),
    FOREIGN KEY (eventID) REFERENCES events(eventID),
    FOREIGN KEY (sourceID) REFERENCES sourceDocs(sourceID)
);

CREATE TABLE riskCategories (
    categoryID INTEGER PRIMARY KEY,  -- e.g. 1
    framework VARCHAR(24) NOT NULL,  -- e.g. 'owasp_llm'
    categoryCode VARCHAR(32) NOT NULL,  -- e.g. 'LLM01'
    categoryName VARCHAR(150),  -- e.g. 'Prompt Injection'
    UNIQUE (framework, categoryCode)
);

CREATE TABLE eventCategories (
    eventID VARCHAR(12) NOT NULL,  -- e.g. '001'
    categoryID INTEGER NOT NULL,  -- e.g. 1
    PRIMARY KEY (eventID, categoryID),
    FOREIGN KEY (eventID) REFERENCES events(eventID),
    FOREIGN KEY (categoryID) REFERENCES riskCategories(categoryID)
);