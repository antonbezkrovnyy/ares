-- PostgreSQL-native K08 grant and owner profile; no plaintext query, RAW or key.
CREATE TABLE k08_grant_v1 (
  scope TEXT NOT NULL, task TEXT NOT NULL, pin TEXT NOT NULL, call TEXT NOT NULL,
  op TEXT NOT NULL, step TEXT NOT NULL, context TEXT NOT NULL,
  active SMALLINT NOT NULL CHECK(active IN (0,1)), opened TEXT, receipt TEXT, receipt_digest TEXT,
  PRIMARY KEY(scope,task,pin), UNIQUE(scope,call), UNIQUE(scope,op),
  CHECK((receipt IS NULL)=(receipt_digest IS NULL)),
  CHECK(receipt IS NULL OR opened IS NOT NULL)
);
CREATE TABLE p4_embedding_policy (
  scope TEXT NOT NULL, stream TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
  body TEXT NOT NULL, digest TEXT NOT NULL,
  PRIMARY KEY(scope,stream,source,operator_id)
);
CREATE FUNCTION guard_k08_grant() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'immutable K08 grant'; END IF;
 IF (NEW.scope,NEW.task,NEW.pin,NEW.call,NEW.op,NEW.step,NEW.context)
     IS DISTINCT FROM (OLD.scope,OLD.task,OLD.pin,OLD.call,OLD.op,OLD.step,OLD.context)
    OR NEW.active>OLD.active
    OR (OLD.receipt IS NOT NULL AND (NEW.receipt,NEW.receipt_digest,NEW.opened)
        IS DISTINCT FROM (OLD.receipt,OLD.receipt_digest,OLD.opened))
    OR (OLD.opened IS NOT NULL AND NEW.opened IS DISTINCT FROM OLD.opened AND
       (OLD.receipt IS NOT NULL OR NEW.opened IS NULL OR
        (OLD.opened::jsonb ? 'denied') OR NOT (NEW.opened::jsonb ? 'denied') OR
        (NEW.opened::jsonb - 'denied') IS DISTINCT FROM OLD.opened::jsonb))
 THEN RAISE EXCEPTION 'immutable K08 grant'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER k08_guard BEFORE UPDATE OR DELETE ON k08_grant_v1 FOR EACH ROW EXECUTE FUNCTION guard_k08_grant();
CREATE FUNCTION guard_p4_embedding_policy() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'immutable embedding policy'; END $$;
CREATE TRIGGER p4_embedding_policy_guard BEFORE UPDATE OR DELETE ON p4_embedding_policy FOR EACH ROW EXECUTE FUNCTION guard_p4_embedding_policy();
