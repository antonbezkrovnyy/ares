-- Provisional normalization draft after independent parser-model agreement.
-- No K01 release or semantic acceptance is created by these records.
CREATE TABLE p5_norm_draft_request (
 scope TEXT NOT NULL,stream TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,
 proposer_task TEXT NOT NULL,draft_task TEXT NOT NULL,expires BIGINT NOT NULL CHECK(expires>0),body TEXT NOT NULL,digest TEXT NOT NULL,
 PRIMARY KEY(scope,stream,source,operator_id,proposer_task), UNIQUE(scope,draft_task),
 FOREIGN KEY(scope,stream,source,operator_id,proposer_task) REFERENCES p4_review_execution(scope,stream,source,operator_id,proposer_task)
);
CREATE TABLE p5_norm_draft_route (
 scope TEXT NOT NULL,stream TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,
 body TEXT NOT NULL,digest TEXT NOT NULL,file_sha TEXT NOT NULL,revoked BOOLEAN NOT NULL DEFAULT FALSE,
 PRIMARY KEY(scope,stream,source,operator_id)
);
CREATE TABLE p5_norm_draft_execution (
 scope TEXT NOT NULL,stream TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,
 proposer_task TEXT NOT NULL,draft_task TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('started','drafted','insufficient','needs_reconcile')),
 body TEXT NOT NULL,digest TEXT NOT NULL,rule TEXT,
 PRIMARY KEY(scope,stream,source,operator_id,proposer_task), UNIQUE(scope,draft_task),
 FOREIGN KEY(scope,stream,source,operator_id,proposer_task) REFERENCES p5_norm_draft_request(scope,stream,source,operator_id,proposer_task)
);
