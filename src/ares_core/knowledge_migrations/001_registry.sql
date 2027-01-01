-- K01. All object identities, receipts, graph edges and cursors are scope-local.
CREATE TABLE k01_candidates (
    scope TEXT NOT NULL, domain TEXT NOT NULL, kind TEXT NOT NULL, entity_id TEXT NOT NULL,
    version TEXT NOT NULL, digest TEXT NOT NULL, wire_id TEXT NOT NULL, manifest TEXT NOT NULL,
    content TEXT NOT NULL, PRIMARY KEY (scope,digest), UNIQUE (scope,wire_id),
    UNIQUE (scope,domain,kind,entity_id,version,digest)
);
CREATE TABLE k01_evidence (
    scope TEXT NOT NULL, domain TEXT NOT NULL, entity_id TEXT NOT NULL, kind TEXT NOT NULL,
    digest TEXT NOT NULL, content TEXT NOT NULL, PRIMARY KEY (scope,domain,entity_id),
    UNIQUE (scope,digest)
);
CREATE TABLE k01_edges (
    scope TEXT NOT NULL, owner_digest TEXT NOT NULL, target_digest TEXT NOT NULL,
    PRIMARY KEY (scope,owner_digest,target_digest),
    FOREIGN KEY (scope,owner_digest) REFERENCES k01_candidates(scope,digest),
    FOREIGN KEY (scope,target_digest) REFERENCES k01_candidates(scope,digest)
);
CREATE INDEX k01_reverse ON k01_edges(scope,target_digest,owner_digest);
CREATE TABLE k01_releases (
    scope TEXT NOT NULL, domain TEXT NOT NULL, kind TEXT NOT NULL, entity_id TEXT NOT NULL,
    version TEXT NOT NULL, digest TEXT NOT NULL, ordinal BIGINT NOT NULL CHECK (ordinal>0),
    gate_receipt TEXT NOT NULL, PRIMARY KEY (scope,domain,kind,entity_id,version),
    UNIQUE (scope,ordinal), UNIQUE (scope,digest),
    FOREIGN KEY (scope,domain,kind,entity_id,version,digest)
        REFERENCES k01_candidates(scope,domain,kind,entity_id,version,digest)
);
CREATE INDEX k01_listing ON k01_releases(scope,domain,kind,ordinal);
CREATE TABLE k01_heads (
    scope TEXT NOT NULL, domain TEXT NOT NULL, kind TEXT NOT NULL,
    entity_id TEXT NOT NULL, digest TEXT NOT NULL, PRIMARY KEY (scope,domain,kind,entity_id),
    FOREIGN KEY (scope,digest) REFERENCES k01_releases(scope,digest)
);
CREATE TABLE k01_operations (
    scope TEXT NOT NULL, domain TEXT NOT NULL, operation_id TEXT NOT NULL,
    actor TEXT NOT NULL, action TEXT NOT NULL, fingerprint TEXT NOT NULL,
    outcome TEXT NOT NULL, result TEXT NOT NULL,
    PRIMARY KEY (scope,domain,operation_id)
);
CREATE TABLE k01_history (
    scope TEXT NOT NULL, ordinal BIGINT NOT NULL CHECK (ordinal>0), domain TEXT NOT NULL,
    kind TEXT NOT NULL, entity_id TEXT NOT NULL, operation_id TEXT NOT NULL,
    details TEXT NOT NULL, PRIMARY KEY (scope,ordinal), UNIQUE (scope,domain,operation_id),
    FOREIGN KEY (scope,domain,operation_id) REFERENCES k01_operations(scope,domain,operation_id)
);
CREATE INDEX k01_object_history ON k01_history(scope,domain,kind,entity_id,ordinal);
