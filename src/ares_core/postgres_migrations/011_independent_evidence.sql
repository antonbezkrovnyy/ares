-- P4 first independent-evidence lane. Facts only; no reviewer dispatch/promotion.
CREATE TABLE p4_review_seed (
 scope TEXT NOT NULL,stream TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,
 observation TEXT NOT NULL,attempt BIGINT NOT NULL CHECK(attempt=1),
 expires BIGINT NOT NULL CHECK(expires>0),body TEXT NOT NULL,digest TEXT NOT NULL,
 PRIMARY KEY(scope,stream,source,operator_id,observation,attempt),
 FOREIGN KEY(scope,stream,source,operator_id,observation,attempt)
 REFERENCES p3_publication(scope,stream,source,operator_id,observation,attempt)
);
CREATE TABLE p4_observed_evidence (
 scope TEXT NOT NULL,stream TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,
 observation TEXT NOT NULL,attempt BIGINT NOT NULL CHECK(attempt=1),
 proposer_task TEXT NOT NULL,input_digest TEXT NOT NULL,expires BIGINT NOT NULL CHECK(expires>0),
 distinct_from_teaching BOOLEAN NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,
 PRIMARY KEY(scope,stream,source,operator_id,observation,attempt),
 FOREIGN KEY(scope,stream,observation,attempt) REFERENCES k06_occurrences(scope,stream,observation,revision),
 FOREIGN KEY(scope,proposer_task) REFERENCES p3_candidate(scope,task)
);
CREATE INDEX p4_review_seed_expiry ON p4_review_seed(scope,stream,source,operator_id,expires);
CREATE INDEX p4_observed_evidence_task ON p4_observed_evidence(scope,stream,source,operator_id,proposer_task,expires,input_digest);
