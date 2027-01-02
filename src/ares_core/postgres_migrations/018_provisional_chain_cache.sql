-- Immutable control-plane cache generations. No source event or normalized values.
CREATE TABLE p7_chain_cache (
 scope TEXT NOT NULL,stream TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,
 generation BIGINT NOT NULL CHECK(generation>0),body TEXT NOT NULL,digest TEXT NOT NULL,
 PRIMARY KEY(scope,stream,source,operator_id,generation),
 UNIQUE(scope,stream,source,operator_id,digest),
 FOREIGN KEY(scope,stream,source,operator_id) REFERENCES p1_queue(scope,stream,source,operator_id)
);
CREATE FUNCTION p7_chain_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'occurrence.chain_cache_immutable'; END;
$$;
CREATE TRIGGER p7_chain_immutable BEFORE UPDATE OR DELETE ON p7_chain_cache
 FOR EACH ROW EXECUTE FUNCTION p7_chain_immutable();
