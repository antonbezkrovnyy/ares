"""Private actual PG neutral route check; no provider dispatch."""
import unittest
from ares_core.postgres_control_binding import configure,verify_binding
from ares_core.postgres_live_https import provision
from ares_core.stand_pg_live_compose import _approve_derived,_approve_neutral_norm,_approve_neutral_tax
from ares_core.postgres_provisional_normalization import pending_drafts
from ares_core.postgres_provisional_taxonomy import pending_drafts as pending_taxonomy
import test_postgres_occurrence_control as fixture
@unittest.skipUnless(fixture.DSN and fixture.runtime_binary(),"actual PG/Rust")
class NeutralRoute(unittest.TestCase):
    def test_exact_approval_and_replay(self):
        f=fixture.P2Postgres('test_actual_lexical_material_prepares_real_domain_and_pg_admission')
        f.setUp();self.addCleanup(f.doCleanups)
        configure(f.root,f.store,**f.kw)
        expiry=f.f.policy['expires_at_epoch']
        provision(f.root,f.store,b'pg-fixture-key',timeout=5,expires_at_epoch=expiry,max_provider_handoffs=16,authorize=True)
        _approve_derived(f.root,f.store,'normalization',expiry,authorize=True)
        approval=_approve_neutral_norm(f.root,f.store,expiry,authorize=True)
        self.assertEqual(approval,_approve_neutral_norm(f.root,f.store,expiry,authorize=True))
        self.assertEqual(pending_drafts(f.root,f.store,limit=1),(approval['draft_policy_digest'],[]))
        _approve_derived(f.root,f.store,'taxonomy',expiry,authorize=True)
        tax=_approve_neutral_tax(f.root,f.store,expiry,authorize=True)
        self.assertEqual(tax,_approve_neutral_tax(f.root,f.store,expiry,authorize=True))
        self.assertEqual(pending_taxonomy(f.root,f.store,limit=1),(tax['draft_policy_digest'],[]))
        _,_,q=verify_binding(f.root,f.store)
        with q.session._native_occurrence_atomic() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM provider_egress_handoff').fetchone()[0],0)
