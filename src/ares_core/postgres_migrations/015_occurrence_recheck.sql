-- Per occurrence, no grouping and no Parser task or provider effect.
ALTER TABLE p1_job DROP CONSTRAINT p1_job_state_check;
ALTER TABLE p1_job ADD CONSTRAINT p1_job_state_check
 CHECK(state IN ('queued','claimed','expired','blocked','needs_reconcile','staged','reused_lexical'));
CREATE TABLE p5_occurrence_recheck (
 scope TEXT NOT NULL, stream TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
 observation TEXT NOT NULL, attempt BIGINT NOT NULL, body TEXT NOT NULL,digest TEXT NOT NULL,
 PRIMARY KEY(scope,stream,source,operator_id,observation,attempt),
 FOREIGN KEY(scope,stream,source,operator_id,observation,attempt)
 REFERENCES p1_job(scope,stream,source,operator_id,observation,attempt)
);
CREATE FUNCTION p5_immutable_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'occurrence.recheck_immutable'; END;
$$;
CREATE TRIGGER p5_immutable_receipt BEFORE UPDATE OR DELETE ON p5_occurrence_recheck
 FOR EACH ROW EXECUTE FUNCTION p5_immutable_receipt();
