-- Scope/source partition, immutable completion receipts, exact K01 releases and their bundled closure.
CREATE TABLE k06_cursors(scope TEXT, stream TEXT, source TEXT, seq BIGINT NOT NULL,
            PRIMARY KEY(scope,stream,source));
CREATE TABLE k06_feedback(scope TEXT, id TEXT, fingerprint TEXT NOT NULL, origin TEXT NOT NULL,
            PRIMARY KEY(scope,id), UNIQUE(scope,fingerprint));
CREATE TABLE k06_occurrences(scope TEXT, stream TEXT, observation TEXT, revision BIGINT,
            feedback TEXT NOT NULL, resolution TEXT, PRIMARY KEY(scope,stream,observation,revision));
CREATE TABLE k06_work(scope TEXT, feedback TEXT, domain TEXT, task TEXT NOT NULL,
            plan_digest TEXT NOT NULL, PRIMARY KEY(scope,feedback,domain), UNIQUE(scope,task));
CREATE TABLE k06_publications(scope TEXT, task TEXT, release TEXT NOT NULL, binding TEXT NOT NULL,
            PRIMARY KEY(scope,task));
CREATE TABLE k06_requirements(scope TEXT, parent TEXT, child TEXT, criterion TEXT,
            requirement TEXT NOT NULL, PRIMARY KEY(scope,parent,child,criterion));
CREATE TABLE k06_assemblies(scope TEXT, source TEXT, bundle TEXT, evidence TEXT NOT NULL,
            PRIMARY KEY(scope,source,bundle));
