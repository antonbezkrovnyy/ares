-- Shared F04/Temporal control state: transactional with F02, never the
-- authoritative workflow transport. Count and revision values require BIGINT.
CREATE TABLE f04_operations (
    scope TEXT NOT NULL, kind TEXT NOT NULL, operation_id TEXT NOT NULL, digest TEXT NOT NULL,
    outcome TEXT NOT NULL, PRIMARY KEY(scope, operation_id)
);
CREATE TABLE f04_capacity (
    installation TEXT NOT NULL, class TEXT NOT NULL, slots BIGINT NOT NULL,
    PRIMARY KEY(installation, class)
);
CREATE TABLE f04_admission (
    scope TEXT NOT NULL, installation TEXT NOT NULL, id TEXT NOT NULL, task TEXT NOT NULL,
    attempt TEXT NOT NULL, epoch BIGINT NOT NULL, class TEXT NOT NULL, priority TEXT NOT NULL,
    issued TEXT NOT NULL, expires TEXT NOT NULL, state TEXT NOT NULL,
    PRIMARY KEY(scope,id), UNIQUE(scope,task,attempt)
);
CREATE INDEX f04_active_slot ON f04_admission(installation,class,state,expires);
CREATE TABLE f04_route (
    scope TEXT NOT NULL, id TEXT NOT NULL, revision BIGINT NOT NULL, body TEXT NOT NULL,
    PRIMARY KEY(scope,id)
);
CREATE TABLE f04_limit (
    installation TEXT NOT NULL, dimension TEXT NOT NULL, bucket TEXT NOT NULL,
    revision BIGINT NOT NULL, body TEXT NOT NULL, PRIMARY KEY(installation,dimension,bucket)
);
CREATE TABLE f04_call (
    scope TEXT NOT NULL, installation TEXT NOT NULL, call_id TEXT NOT NULL,
    operation_id TEXT NOT NULL, request_digest TEXT NOT NULL, reservation_id TEXT NOT NULL,
    admission_id TEXT NOT NULL, task_id TEXT NOT NULL, attempt_id TEXT NOT NULL,
    epoch BIGINT NOT NULL, provider TEXT NOT NULL, tenant TEXT NOT NULL, payer TEXT NOT NULL,
    route TEXT NOT NULL, request TEXT NOT NULL, created_at TEXT NOT NULL, lease_expires_at TEXT NOT NULL,
    state TEXT NOT NULL, reason TEXT, result TEXT, PRIMARY KEY(scope,call_id),
    UNIQUE(scope,operation_id), UNIQUE(scope,reservation_id)
);
CREATE TABLE f04_retired_call (
    scope TEXT NOT NULL,call_id TEXT NOT NULL,task_id TEXT NOT NULL, closed_at TEXT NOT NULL,
    PRIMARY KEY(scope,call_id)
);
CREATE INDEX f04_call_buckets ON f04_call(installation,provider,tenant,payer,route,state);
CREATE TABLE f04_projection (
    scope TEXT NOT NULL,task_id TEXT NOT NULL,body TEXT NOT NULL,PRIMARY KEY(scope,task_id)
);
CREATE TABLE f04_delivery (
    scope TEXT NOT NULL,id TEXT NOT NULL,task_id TEXT NOT NULL,PRIMARY KEY(scope,id)
);
CREATE TABLE f04_recheck (
    scope TEXT NOT NULL,task_id TEXT NOT NULL,requirement_id TEXT NOT NULL,
    revision BIGINT NOT NULL,outcome TEXT NOT NULL,PRIMARY KEY(scope,task_id,requirement_id,revision)
);
CREATE TABLE temporal_tick (
    scope TEXT NOT NULL, operation_id TEXT NOT NULL, task_id TEXT NOT NULL, attempt_id TEXT NOT NULL,
    epoch BIGINT NOT NULL, revision BIGINT NOT NULL, state TEXT NOT NULL, PRIMARY KEY(scope,operation_id)
);
CREATE UNIQUE INDEX temporal_one_inflight
    ON temporal_tick(scope,task_id,attempt_id,epoch) WHERE state='claimed';
