-- P4 reviewer task request: observation reference only, no raw or dispatch grant.
CREATE TABLE p4_review_request (
 scope TEXT NOT NULL,stream TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,
 proposer_task TEXT NOT NULL,reviewer_task TEXT NOT NULL,observation TEXT NOT NULL,
 attempt BIGINT NOT NULL CHECK(attempt=1),expires BIGINT NOT NULL CHECK(expires>0),body TEXT NOT NULL,digest TEXT NOT NULL,
 PRIMARY KEY(scope,stream,source,operator_id,proposer_task), UNIQUE(scope,reviewer_task),
 FOREIGN KEY(scope,stream,source,operator_id,observation,attempt)
 REFERENCES p4_observed_evidence(scope,stream,source,operator_id,observation,attempt),
 FOREIGN KEY(scope,proposer_task) REFERENCES p3_candidate(scope,task)
);
