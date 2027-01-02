-- P1: owner-approved imported occurrence metadata only. No raw or model dispatch.
CREATE TABLE k06_source_mode (
  scope TEXT NOT NULL, stream TEXT NOT NULL, source TEXT NOT NULL,
  body TEXT NOT NULL, digest TEXT NOT NULL,
  PRIMARY KEY(scope,stream,source)
);
CREATE FUNCTION k06_immutable_mode() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'feedback.occurrence_mode_immutable'; END;
$$;
CREATE TRIGGER k06_occurrence_mode_immutable BEFORE UPDATE OR DELETE ON k06_source_mode
FOR EACH ROW EXECUTE FUNCTION k06_immutable_mode();
CREATE FUNCTION k06_occurrence_fence() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE pinned TEXT;
BEGIN
  SELECT digest INTO pinned FROM k06_source_mode WHERE scope=NEW.scope
    AND stream=NEW.origin::jsonb->>'stream_id' AND source=NEW.origin::jsonb->>'source';
  IF (pinned IS NOT NULL AND
       ((NEW.origin::jsonb->>'identity_mode') IS DISTINCT FROM 'per_occurrence_v1'
        OR (NEW.origin::jsonb->>'mode_digest') IS DISTINCT FROM pinned))
     OR (pinned IS NULL AND (NEW.origin::jsonb->>'identity_mode') IS NOT NULL) THEN
    RAISE EXCEPTION 'feedback.occurrence_mode_required';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER k06_occurrence_mode_fence BEFORE INSERT OR UPDATE ON k06_feedback
FOR EACH ROW EXECUTE FUNCTION k06_occurrence_fence();

CREATE TABLE p1_queue (
  scope TEXT NOT NULL, stream TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
  body TEXT NOT NULL, digest TEXT NOT NULL, cursor BIGINT NOT NULL DEFAULT 0 CHECK(cursor>=0),
  revoked BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY(scope,stream,source,operator_id)
);
CREATE TABLE p1_job (
  scope TEXT NOT NULL, stream TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
  observation TEXT NOT NULL, attempt BIGINT NOT NULL CHECK(attempt=1),
  first_seq BIGINT NOT NULL CHECK(first_seq>0), expires BIGINT NOT NULL CHECK(expires>0),
  revision BIGINT NOT NULL CHECK(revision>0), state TEXT NOT NULL
    CHECK(state IN ('queued','claimed','expired','blocked','needs_reconcile')),
  body TEXT NOT NULL,digest TEXT NOT NULL,lease_until BIGINT,
  PRIMARY KEY(scope,stream,source,operator_id,observation,attempt),
  UNIQUE(scope,stream,source,operator_id,first_seq),
  FOREIGN KEY(scope,stream,source,operator_id) REFERENCES p1_queue(scope,stream,source,operator_id)
);
CREATE INDEX p1_ready ON p1_job(scope,stream,source,operator_id,state,expires,first_seq);
CREATE INDEX p1_lease ON p1_job(scope,stream,source,operator_id,state,lease_until);
CREATE TABLE p1_receipt (
 scope TEXT NOT NULL, stream TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
 operation TEXT NOT NULL, request_digest TEXT NOT NULL, body TEXT NOT NULL, digest TEXT NOT NULL,
 PRIMARY KEY(scope,stream,source,operator_id,operation)
);
