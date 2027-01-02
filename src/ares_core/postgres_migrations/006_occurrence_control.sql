-- P2 owner-bound authority and admission link; no provider credentials/material.
CREATE TABLE p2_control_binding (
 scope TEXT NOT NULL, stream TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
 binding_id TEXT NOT NULL, body TEXT NOT NULL,digest TEXT NOT NULL,
 PRIMARY KEY(scope,stream,source,operator_id), UNIQUE(binding_id)
);
CREATE TABLE p2_ingress_cursor (
 scope TEXT NOT NULL, stream TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
 sequence BIGINT NOT NULL CHECK(sequence>=0),
 PRIMARY KEY(scope,stream,source,operator_id),
 FOREIGN KEY(scope,stream,source,operator_id) REFERENCES p2_control_binding(scope,stream,source,operator_id)
);
CREATE TABLE p2_ingress_disposition (
 scope TEXT NOT NULL, stream TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
 sequence BIGINT NOT NULL CHECK(sequence>0),
 observation TEXT, attempt BIGINT, source_digest TEXT NOT NULL, outcome TEXT NOT NULL,
 PRIMARY KEY(scope,stream,source,operator_id,sequence),
 FOREIGN KEY(scope,stream,source,operator_id) REFERENCES p2_ingress_cursor(scope,stream,source,operator_id)
);
CREATE TABLE p2_claim_task (
 scope TEXT NOT NULL, stream TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
 observation TEXT NOT NULL, attempt BIGINT NOT NULL, claim_id TEXT NOT NULL, claim_revision BIGINT NOT NULL,
 task TEXT NOT NULL, plan_digest TEXT NOT NULL, body TEXT NOT NULL,digest TEXT NOT NULL,
 PRIMARY KEY(scope,stream,source,operator_id,observation,attempt),
 UNIQUE(scope,task),
 FOREIGN KEY(scope,stream,source,operator_id,observation,attempt)
   REFERENCES p1_job(scope,stream,source,operator_id,observation,attempt)
);
