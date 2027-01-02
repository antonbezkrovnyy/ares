-- P5 safe, append-only live research observations. No protected prompt/result,
-- source text, model prose or candidate body. App role gets SELECT+INSERT only.
CREATE TABLE p5_agent_trace (
 scope TEXT NOT NULL, stream TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
 observation TEXT NOT NULL, attempt BIGINT NOT NULL, task TEXT NOT NULL,
 sequence BIGINT NOT NULL CHECK(sequence>0), digest TEXT NOT NULL, body TEXT NOT NULL,
 PRIMARY KEY(scope,stream,source,operator_id,task,sequence), UNIQUE(scope,task,digest),
 FOREIGN KEY(scope,stream,source,operator_id,observation,attempt)
   REFERENCES p2_claim_task(scope,stream,source,operator_id,observation,attempt)
);
