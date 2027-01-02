-- P4 explicit reviewer route and durable one-shot execution receipts.
CREATE TABLE p4_review_route (
 scope TEXT NOT NULL,stream TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,
 body TEXT NOT NULL,digest TEXT NOT NULL,file_sha TEXT NOT NULL,revoked BOOLEAN NOT NULL DEFAULT FALSE,
 PRIMARY KEY(scope,stream,source,operator_id)
);
CREATE TABLE p4_review_execution (
 scope TEXT NOT NULL,stream TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,
 proposer_task TEXT NOT NULL,reviewer_task TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('started','reviewed','needs_reconcile')),
 body TEXT NOT NULL,digest TEXT NOT NULL,
 PRIMARY KEY(scope,stream,source,operator_id,proposer_task), UNIQUE(scope,reviewer_task),
 FOREIGN KEY(scope,stream,source,operator_id,proposer_task)
 REFERENCES p4_review_request(scope,stream,source,operator_id,proposer_task)
);
