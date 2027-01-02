-- Owner-approved provider gate ledger colocated with F02/F04.
-- No raw material, request body, credentials or provider response are stored here.
CREATE TABLE provider_egress_account (
  installation TEXT NOT NULL, account_id TEXT NOT NULL,
  body TEXT NOT NULL, digest TEXT NOT NULL,
  highwater_ms BIGINT NOT NULL CHECK(highwater_ms>=0),
  PRIMARY KEY(installation,account_id)
);
CREATE TABLE provider_egress_policy (
  scope TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
  body TEXT NOT NULL, digest TEXT NOT NULL, file_sha TEXT NOT NULL,
  revoked SMALLINT NOT NULL CHECK(revoked IN (0,1)),
  PRIMARY KEY(scope,source,operator_id)
);
CREATE TABLE provider_egress_binding (
  scope TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
  task_id TEXT NOT NULL, body TEXT NOT NULL, digest TEXT NOT NULL,
  PRIMARY KEY(scope,task_id)
);
CREATE TABLE provider_egress_handoff (
  installation TEXT NOT NULL, account_id TEXT NOT NULL, scope TEXT NOT NULL,
  call_id TEXT NOT NULL, policy_digest TEXT NOT NULL,
  recorded_at_ms BIGINT NOT NULL CHECK(recorded_at_ms>0),
  body TEXT NOT NULL, digest TEXT NOT NULL,
  PRIMARY KEY(scope,call_id),
  FOREIGN KEY(installation,account_id) REFERENCES provider_egress_account(installation,account_id)
);
CREATE INDEX provider_egress_rate ON provider_egress_handoff(installation,account_id,recorded_at_ms);
CREATE TABLE provider_egress_rate_permit (
  installation TEXT NOT NULL, account_id TEXT NOT NULL, scope TEXT NOT NULL,
  call_id TEXT NOT NULL, policy_digest TEXT NOT NULL, request_digest TEXT NOT NULL,
  expires_at_ms BIGINT NOT NULL CHECK(expires_at_ms>0),
  PRIMARY KEY(scope,call_id),
  FOREIGN KEY(installation,account_id) REFERENCES provider_egress_account(installation,account_id)
);
CREATE INDEX provider_egress_permit_rate ON provider_egress_rate_permit(installation,account_id,expires_at_ms);
CREATE TABLE provider_https_approval (
  scope TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
  body TEXT NOT NULL, digest TEXT NOT NULL, file_sha TEXT NOT NULL,
  PRIMARY KEY(scope,source,operator_id)
);
CREATE TABLE provider_downstream_https_approval (
  scope TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
  domain TEXT NOT NULL CHECK(domain IN ('normalization','taxonomy')),
  body TEXT NOT NULL, digest TEXT NOT NULL, file_sha TEXT NOT NULL,
  PRIMARY KEY(scope,source,operator_id,domain)
);

-- Receipts and exact material bindings cannot be altered or removed by a later
-- application command. An account's wall-clock high-water may only advance;
-- a revoked policy cannot be re-enabled by replaying its approval.
CREATE FUNCTION provider_egress_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'egress.immutable'; END;
$$;
CREATE TRIGGER provider_binding_immutable BEFORE UPDATE OR DELETE ON provider_egress_binding
FOR EACH ROW EXECUTE FUNCTION provider_egress_immutable();
CREATE TRIGGER provider_handoff_immutable BEFORE UPDATE OR DELETE ON provider_egress_handoff
FOR EACH ROW EXECUTE FUNCTION provider_egress_immutable();
CREATE TRIGGER provider_https_immutable BEFORE UPDATE OR DELETE ON provider_https_approval
FOR EACH ROW EXECUTE FUNCTION provider_egress_immutable();
CREATE TRIGGER provider_downstream_https_immutable BEFORE UPDATE OR DELETE ON provider_downstream_https_approval
FOR EACH ROW EXECUTE FUNCTION provider_egress_immutable();
CREATE TRIGGER provider_permit_immutable BEFORE UPDATE ON provider_egress_rate_permit
FOR EACH ROW EXECUTE FUNCTION provider_egress_immutable();
CREATE TRIGGER provider_account_no_delete BEFORE DELETE ON provider_egress_account
FOR EACH ROW EXECUTE FUNCTION provider_egress_immutable();
CREATE TRIGGER provider_policy_no_delete BEFORE DELETE ON provider_egress_policy
FOR EACH ROW EXECUTE FUNCTION provider_egress_immutable();

CREATE FUNCTION provider_account_monotonic() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (NEW.installation,NEW.account_id,NEW.body,NEW.digest) IS DISTINCT FROM
    (OLD.installation,OLD.account_id,OLD.body,OLD.digest) OR NEW.highwater_ms<OLD.highwater_ms THEN
    RAISE EXCEPTION 'egress.account_immutable';
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER provider_account_monotonic BEFORE UPDATE ON provider_egress_account
FOR EACH ROW EXECUTE FUNCTION provider_account_monotonic();
CREATE FUNCTION provider_policy_monotonic() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (NEW.scope,NEW.source,NEW.operator_id,NEW.body,NEW.digest,NEW.file_sha) IS DISTINCT FROM
    (OLD.scope,OLD.source,OLD.operator_id,OLD.body,OLD.digest,OLD.file_sha) OR NEW.revoked<OLD.revoked THEN
    RAISE EXCEPTION 'egress.policy_immutable';
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER provider_policy_monotonic BEFORE UPDATE ON provider_egress_policy
FOR EACH ROW EXECUTE FUNCTION provider_policy_monotonic();
