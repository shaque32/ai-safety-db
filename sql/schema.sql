CREATE DATABASE IF NOT EXISTS AISafetyIncidents;
USE AISafetyIncidents;

CREATE TABLE riskVectors (
    vectorID INTEGER PRIMARY KEY,
    vectorName VARCHAR(60) NOT NULL UNIQUE
);

CREATE TABLE events (
    eventID VARCHAR(12) PRIMARY KEY,
    reportMonth DATE NOT NULL,
    eventName VARCHAR(255) NOT NULL,
    eventType VARCHAR(32) NOT NULL,
    AIRole VARCHAR(16) NOT NULL,
    vectorID INTEGER NOT NULL,
    channelIn VARCHAR(60) NOT NULL,
    authority VARCHAR(40) NOT NULL,
    channelOut VARCHAR(40) NOT NULL,
    adversarial BOOLEAN NOT NULL,
    outcome VARCHAR(40) NOT NULL,
    verificationStatus VARCHAR(20) NOT NULL,
    summary TEXT,
    CHECK (eventType IN ('incident', 'vulnerability-disclosure', 'threat-report')),
    CHECK (verificationStatus IN ('confirmed', 'reported', 'disputed')),
    FOREIGN KEY (vectorID) REFERENCES riskVectors(vectorID)
);

CREATE TABLE sourceDocs (
    sourceID INTEGER PRIMARY KEY,
    sourceURL VARCHAR(1000) NOT NULL,
    sourceTitle VARCHAR(255),
    publisher VARCHAR(255),
    accessedOn DATE
);

CREATE TABLE eventSources (
    eventID VARCHAR(12) NOT NULL,
    sourceID INTEGER NOT NULL,
    isPrimary BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (eventID, sourceID),
    FOREIGN KEY (eventID) REFERENCES events(eventID),
    FOREIGN KEY (sourceID) REFERENCES sourceDocs(sourceID)
);

CREATE TABLE riskCategories (
    categoryID INTEGER PRIMARY KEY,
    framework VARCHAR(24) NOT NULL,
    categoryCode VARCHAR(32) NOT NULL,
    categoryName VARCHAR(150),
    UNIQUE (framework, categoryCode)
);

CREATE TABLE eventCategories (
    eventID VARCHAR(12) NOT NULL,
    categoryID INTEGER NOT NULL,
    PRIMARY KEY (eventID, categoryID),
    FOREIGN KEY (eventID) REFERENCES events(eventID),
    FOREIGN KEY (categoryID) REFERENCES riskCategories(categoryID)
);