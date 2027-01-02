-- P3: owner-local provisional lexical result (not K01 semantic release).
ALTER TABLE p1_job DROP CONSTRAINT p1_job_state_check;
ALTER TABLE p1_job ADD CONSTRAINT p1_job_state_check
 CHECK(state IN ('queued','claimed','expired','blocked','needs_reconcile','staged'));
CREATE TABLE p3_candidate (
 scope TEXT NOT NULL, stream TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
 observation TEXT NOT NULL, attempt BIGINT NOT NULL, task TEXT NOT NULL, operation TEXT NOT NULL,
 body TEXT NOT NULL,digest TEXT NOT NULL, rule TEXT NOT NULL,
 PRIMARY KEY(scope,stream,source,operator_id,observation,attempt),
 UNIQUE(scope,task), UNIQUE(scope,operation),
 FOREIGN KEY(scope,stream,source,operator_id,observation,attempt)
   REFERENCES p2_claim_task(scope,stream,source,operator_id,observation,attempt)
);
CREATE TABLE p3_overlay (
 scope TEXT NOT NULL, stream TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
 generation BIGINT NOT NULL CHECK(generation>0), overlay_id TEXT NOT NULL, body TEXT NOT NULL,digest TEXT NOT NULL,
 PRIMARY KEY(scope,stream,source,operator_id,overlay_id),
 UNIQUE(scope,stream,source,operator_id,generation)
);
CREATE TABLE p3_overlay_head (
 scope TEXT NOT NULL, stream TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
 generation BIGINT NOT NULL CHECK(generation>0), overlay_id TEXT NOT NULL,digest TEXT NOT NULL,
 PRIMARY KEY(scope,stream,source,operator_id),
 FOREIGN KEY(scope,stream,source,operator_id,overlay_id)
 REFERENCES p3_overlay(scope,stream,source,operator_id,overlay_id)
);
CREATE TABLE p3_publication (
 scope TEXT NOT NULL, stream TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
 observation TEXT NOT NULL, attempt BIGINT NOT NULL, operation TEXT NOT NULL,
 body TEXT NOT NULL,digest TEXT NOT NULL,
 PRIMARY KEY(scope,stream,source,operator_id,observation,attempt),
 UNIQUE(scope,operation),
 FOREIGN KEY(scope,stream,source,operator_id,observation,attempt)
   REFERENCES p3_candidate(scope,stream,source,operator_id,observation,attempt)
);
CREATE TABLE p3_export (
 scope TEXT NOT NULL, stream TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
 generation BIGINT NOT NULL CHECK(generation>0), overlay_id TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','exported')), digest TEXT NOT NULL,
 PRIMARY KEY(scope,stream,source,operator_id,generation),
 FOREIGN KEY(scope,stream,source,operator_id,overlay_id)
 REFERENCES p3_overlay(scope,stream,source,operator_id,overlay_id)
);
