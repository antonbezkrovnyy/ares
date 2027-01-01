-- Bounded NATS publication should not scan internal transition records.
CREATE INDEX f02_outbox_wire_pending ON f02_outbox(scope, ordinal)
    WHERE published=0 AND envelope IS NOT NULL;
