-- Owner-reviewed public documentation search for a PG-bound live source.
-- No raw log, dynamic query, provider credential or external snippet persists.
CREATE TABLE pg_live_search_policy (
 scope TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
 binding_digest TEXT NOT NULL, origin_digest TEXT NOT NULL,
 body BYTEA NOT NULL, digest TEXT NOT NULL, file_sha TEXT NOT NULL, catalog_sha TEXT,
 revoked BOOLEAN NOT NULL DEFAULT FALSE,
 PRIMARY KEY(scope,source,operator_id)
);
CREATE FUNCTION pg_live_search_policy_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'search.policy_immutable'; END IF;
 IF (NEW.scope,NEW.source,NEW.operator_id,NEW.binding_digest,NEW.origin_digest,NEW.body,NEW.digest,NEW.file_sha,NEW.catalog_sha) IS DISTINCT FROM
    (OLD.scope,OLD.source,OLD.operator_id,OLD.binding_digest,OLD.origin_digest,OLD.body,OLD.digest,OLD.file_sha,OLD.catalog_sha) OR (OLD.revoked AND NOT NEW.revoked) THEN
    RAISE EXCEPTION 'search.policy_immutable';
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER pg_live_search_policy_immutable BEFORE UPDATE OR DELETE ON pg_live_search_policy
FOR EACH ROW EXECUTE FUNCTION pg_live_search_policy_immutable();
