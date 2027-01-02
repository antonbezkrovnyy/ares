-- Explicit operator authority to retire only expired, settled F07 failure metadata.
CREATE TABLE p8_retirement_policy (
 scope TEXT NOT NULL,stream TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,
 body TEXT NOT NULL,digest TEXT NOT NULL,scan_after BIGINT NOT NULL DEFAULT 0 CHECK(scan_after>=0),
 PRIMARY KEY(scope,stream,source,operator_id),
 FOREIGN KEY(scope,stream,source,operator_id) REFERENCES p1_queue(scope,stream,source,operator_id)
);
CREATE TABLE p8_retirement_grant (
 scope TEXT NOT NULL,stream TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,
 sequence BIGINT NOT NULL CHECK(sequence>0),observation TEXT NOT NULL,attempt BIGINT NOT NULL CHECK(attempt=1),
 body TEXT NOT NULL,digest TEXT NOT NULL,
 PRIMARY KEY(scope,stream,source,operator_id,sequence),
 UNIQUE(scope,stream,source,operator_id,observation,attempt),
 FOREIGN KEY(scope,stream,source,operator_id,sequence)
 REFERENCES p2_ingress_disposition(scope,stream,source,operator_id,sequence)
);
CREATE FUNCTION p8_retirement_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'occurrence.retirement_grant_immutable'; END;
$$;
CREATE TRIGGER p8_retirement_grant_immutable BEFORE UPDATE OR DELETE ON p8_retirement_grant
 FOR EACH ROW EXECUTE FUNCTION p8_retirement_immutable();
CREATE FUNCTION p8_retirement_policy_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' OR NEW.scope<>OLD.scope OR NEW.stream<>OLD.stream OR NEW.source<>OLD.source OR
    NEW.operator_id<>OLD.operator_id OR NEW.body<>OLD.body OR NEW.digest<>OLD.digest THEN
   RAISE EXCEPTION 'occurrence.retirement_policy_immutable';
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER p8_retirement_policy_immutable BEFORE UPDATE OR DELETE ON p8_retirement_policy
 FOR EACH ROW EXECUTE FUNCTION p8_retirement_policy_immutable();
