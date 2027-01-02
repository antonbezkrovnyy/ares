"""Exact repository-owned provider egress statements for native PostgreSQL.

No general query rewriting or arbitrary provider-table writes. Migration 007
owns schema creation; exact SQLite constructor declarations are only fingerprints.
"""
import re

TABLE = re.compile(r"\bprovider_(?:egress_(?:account|policy|binding|handoff|rate_permit)|https_approval|downstream_https_approval)\b", re.IGNORECASE)

QUERIES = frozenset({
    'DELETE FROM provider_egress_rate_permit WHERE installation=? AND account_id=? AND expires_at_ms<=?',
    'DELETE FROM provider_egress_rate_permit WHERE scope=? AND call_id=?',
    'INSERT INTO provider_downstream_https_approval VALUES(?,?,?,?,?,?,?)',
    'INSERT INTO provider_egress_account VALUES(?,?,?,?,0)',
    'INSERT INTO provider_egress_binding VALUES(?,?,?,?,?,?)',
    'INSERT INTO provider_egress_handoff VALUES(?,?,?,?,?,?,?,?)',
    'INSERT INTO provider_egress_policy VALUES(?,?,?,?,?,?,0)',
    'INSERT INTO provider_egress_rate_permit VALUES(?,?,?,?,?,?,?)',
    'INSERT INTO provider_https_approval VALUES(?,?,?,?,?,?)',
    'SELECT * FROM provider_egress_account WHERE installation=? AND account_id=?',
    'SELECT * FROM provider_egress_binding WHERE scope=? AND task_id=?',
    'SELECT * FROM provider_egress_handoff WHERE installation=? AND account_id=? AND recorded_at_ms>? ORDER BY recorded_at_ms',
    'SELECT * FROM provider_egress_handoff WHERE installation=? AND account_id=? AND scope=? AND policy_digest=?',
    'SELECT * FROM provider_egress_handoff WHERE scope=? AND call_id=?',
    'SELECT * FROM provider_egress_policy WHERE scope=? AND source=? AND operator_id=?',
    'SELECT * FROM provider_egress_rate_permit WHERE scope=? AND call_id=?',
    'SELECT 1 FROM provider_egress_handoff WHERE scope=? AND call_id=?',
    'SELECT 1 FROM provider_egress_rate_permit WHERE scope=? AND call_id=?',
    'SELECT body,digest FROM provider_egress_account WHERE installation=? AND account_id=?',
    'SELECT body,digest FROM provider_egress_binding WHERE scope=? AND task_id=?',
    'SELECT body,digest,file_sha FROM provider_downstream_https_approval WHERE scope=? AND source=? AND operator_id=? AND domain=?',
    'SELECT body,digest,file_sha FROM provider_https_approval WHERE scope=? AND source=? AND operator_id=?',
    'SELECT count(*) FROM provider_egress_handoff h JOIN f04_call c ON c.scope=h.scope AND c.call_id=h.call_id WHERE c.scope=? AND c.task_id=?',
    'SELECT count(*) FROM provider_https_approval',
    'SELECT count(*),max(recorded_at_ms) FROM provider_egress_handoff WHERE installation=? AND account_id=?',
    'SELECT digest FROM provider_https_approval WHERE scope=? AND source=? AND operator_id=?',
    'SELECT max(recorded_at_ms) FROM provider_egress_handoff WHERE installation=? AND account_id=?',
    'SELECT scope,call_id,expires_at_ms FROM provider_egress_rate_permit WHERE installation=? AND account_id=? AND expires_at_ms>?',
    'UPDATE provider_egress_account SET highwater_ms=? WHERE installation=? AND account_id=?',
    'UPDATE provider_egress_policy SET revoked=1 WHERE scope=? AND source=? AND operator_id=?',
})

DDL_HASHES = frozenset({
    '121aeff1e0ceacba557f496c1ed2ca8e6d2baf714ebb826b1262a9e156052533',  # CREATE TABLE IF NOT EXISTS provider_https_approval
    'b896700bbe0c780fe330dd62c90f9776bddc00553f37ecda246f717bbde35f89',  # CREATE TABLE IF NOT EXISTS provider_egress_account
    'eb5b528fd709f6ab5020cba8537a3780a00739f12b266812e6b1cc09851574dc',  # CREATE TABLE IF NOT EXISTS provider_egress_policy
    '5c594718bff37a9b740e1adf50f1f51ca193fe30da9db60e15d1a805377e916c',  # CREATE TABLE IF NOT EXISTS provider_egress_binding
    '57e7402b1fcecb44dd29f68b59145b82fd2120a2c5f2c80b363ab2a31fce48b2',  # CREATE TABLE IF NOT EXISTS provider_egress_handoff
    '3efec44fca6156c7319e869e10214acb3e612a968be1ee8575814ea26d5b967e',  # CREATE INDEX IF NOT EXISTS provider_egress_rate ON provider_egress_handoff
    'bc79e0f71c2bb1ccf73d53079e86d83504e0fb737e8bf612e52329ba00516ecc',  # CREATE TABLE IF NOT EXISTS provider_egress_rate_permit
    '45ae847224c54831e9d8205b9c6d664d054e620e85f51f4e06b360b95d719e66',  # CREATE INDEX IF NOT EXISTS provider_egress_permit_rate ON provider_egress_rate_permit
    '213f6f4cc96b294c05b3462f9bf1dae870bf2b4ad010284bc5df193e7e74bf96',  # CREATE TABLE IF NOT EXISTS provider_downstream_https_approval
})
