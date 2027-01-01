-- F02 authoritative state. Scope and canonical documents are text deliberately:
-- canonical byte representation is preserved instead of round-tripping through JSONB.
-- Every transaction goes through the F02 component lock.
CREATE TABLE f02_history (
    scope TEXT NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL,
    revision BIGINT NOT NULL CHECK (revision > 0 AND revision <= 9007199254740991),
    value TEXT NOT NULL CHECK (json_typeof(value::json) = 'object'),
    effect_task_id TEXT, effect_state TEXT, requirement_source_task_id TEXT,
    CHECK ((kind = 'effect') = (effect_task_id IS NOT NULL AND effect_state IS NOT NULL)),
    CHECK ((kind = 'requirement') = (requirement_source_task_id IS NOT NULL)),
    PRIMARY KEY (scope, kind, id, revision)
);
CREATE INDEX f02_effect_task ON f02_history
    (scope, effect_task_id, id, revision) WHERE kind = 'effect';
CREATE INDEX f02_requirement_source ON f02_history
    (scope, requirement_source_task_id, id, revision) WHERE kind = 'requirement';

CREATE TABLE f02_operations (
    scope TEXT NOT NULL, operation_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
    subject_kind TEXT NOT NULL, subject_id TEXT NOT NULL, outcome TEXT NOT NULL
        CHECK (json_typeof(outcome::json) = 'object'),
    created_at TEXT NOT NULL,
    PRIMARY KEY (scope, operation_id)
);
CREATE TABLE f02_inbox (
    scope TEXT NOT NULL, message_id TEXT NOT NULL, envelope_fingerprint TEXT NOT NULL,
    operation_id TEXT NOT NULL, PRIMARY KEY (scope, message_id),
    FOREIGN KEY (scope, operation_id) REFERENCES f02_operations(scope, operation_id)
);
CREATE TABLE f02_outbox (
    ordinal BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scope TEXT NOT NULL, event_id TEXT NOT NULL, operation_id TEXT NOT NULL,
    event_type TEXT NOT NULL, subject_kind TEXT NOT NULL, subject_id TEXT NOT NULL,
    revision BIGINT NOT NULL CHECK (revision > 0 AND revision <= 9007199254740991),
    created_at TEXT NOT NULL, published INTEGER NOT NULL DEFAULT 0 CHECK (published IN (0,1)),
    envelope TEXT CHECK (envelope IS NULL OR json_typeof(envelope::json) = 'object'),
    UNIQUE (scope, event_id), UNIQUE (scope, operation_id),
    FOREIGN KEY (scope, operation_id) REFERENCES f02_operations(scope, operation_id)
);
CREATE INDEX f02_outbox_pending ON f02_outbox(scope, published, ordinal);

CREATE TABLE f02_edges (
    scope TEXT NOT NULL, requirement_id TEXT NOT NULL, source TEXT NOT NULL, target TEXT NOT NULL,
    PRIMARY KEY (scope, requirement_id), CHECK (source <> target)
);
CREATE INDEX f02_edges_by_source ON f02_edges(scope, source);
