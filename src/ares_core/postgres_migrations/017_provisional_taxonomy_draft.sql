-- Provisional taxonomy draft follows actual native normalized draft applicability.
-- No K01 semantic acceptance, publication, activation, or final event authority.
CREATE TABLE p6_tax_draft_request (
 scope TEXT NOT NULL,stream TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,
 proposer_task TEXT NOT NULL,draft_task TEXT NOT NULL,expires BIGINT NOT NULL CHECK(expires>0),body TEXT NOT NULL,digest TEXT NOT NULL,
 PRIMARY KEY(scope,stream,source,operator_id,proposer_task), UNIQUE(scope,draft_task),
 FOREIGN KEY(scope,stream,source,operator_id,proposer_task) REFERENCES p5_norm_draft_execution(scope,stream,source,operator_id,proposer_task)
);
CREATE TABLE p6_tax_draft_route (
 scope TEXT NOT NULL,stream TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,
 body TEXT NOT NULL,digest TEXT NOT NULL,file_sha TEXT NOT NULL,revoked BOOLEAN NOT NULL DEFAULT FALSE,
 PRIMARY KEY(scope,stream,source,operator_id)
);
CREATE TABLE p6_tax_draft_execution (
 scope TEXT NOT NULL,stream TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,
 proposer_task TEXT NOT NULL,draft_task TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('started','drafted','proposed_unverified','insufficient','needs_reconcile')),
 body TEXT NOT NULL,digest TEXT NOT NULL,rule TEXT,
 PRIMARY KEY(scope,stream,source,operator_id,proposer_task), UNIQUE(scope,draft_task),
 FOREIGN KEY(scope,stream,source,operator_id,proposer_task) REFERENCES p6_tax_draft_request(scope,stream,source,operator_id,proposer_task)
);
