"""Black-box checks across foundation boundaries. All inputs are synthetic; no network."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from ares_core.contracts import command_fingerprint, envelope_digest, validate_contract, validate_envelope
from ares_core.state import SQLiteStateStore, StateError


def new_id() -> str:
    return str(uuid4())


def vectors() -> dict:
    filename = Path(__file__).resolve().parents[1] / 'schemas/f01/fixtures/contract-vectors.json'
    return json.loads(filename.read_text(encoding='utf-8'))


def examples() -> dict:
    return vectors()['examples']


class ResearchDeliveryIntegration(unittest.TestCase):
    def test_restarted_consumer_replays_one_research_without_a_second_effect(self):
        # Acknowledgement was lost after commit. A replay is safe even in a fresh owner process.
        vectors = examples()
        principal, command = vectors['Principal'], vectors['research.create']
        validate_envelope(command)
        scope = command['scope']
        with TemporaryDirectory() as tmp:
            dbpath = Path(tmp) / 'state.sqlite3'
            with SQLiteStateStore(dbpath) as first:
                session = first.session(scope, principal)
                research = session.apply_envelope(command)
                validate_contract('ResearchRequest', research)
                self.assertEqual(research['revision'], 1)
                outbox = session.list_outbox()
                self.assertEqual(len(outbox), 1)
                event = outbox[0]['envelope']
                validate_envelope(event)
                self.assertEqual(event['message_type'], 'research.created')
                self.assertEqual(event['causation_id'], command['message_id'])
                self.assertEqual(event['operation_id'], command['operation_id'])
                self.assertEqual(event['subject']['id'], research['research_id'])
            with SQLiteStateStore(dbpath) as restarted:
                session = restarted.session(scope, principal)
                replay = deepcopy(command)
                replay.update(message_id=new_id(), correlation_id=new_id())
                self.assertNotEqual(envelope_digest(replay), envelope_digest(command))
                self.assertEqual(command_fingerprint(replay, principal), command_fingerprint(command, principal))
                self.assertEqual(session.apply_envelope(command), research)
                self.assertEqual(session.apply_envelope(replay), research)
                changed = deepcopy(replay)
                changed['message_id'] = new_id()
                changed['payload']['data']['input_count'] += 1
                with self.assertRaises(StateError) as conflict:
                    session.apply_envelope(changed)
                self.assertEqual(conflict.exception.code, 'operation.key_conflict')
                self.assertEqual(session.get_research(research['research_id'], revision=1), research)
                self.assertEqual(len(session.list_outbox()), 1)
                self.assertEqual(session.operation_result(command['operation_id']), research)

    def test_independent_consumers_racing_one_operation_commit_one_research(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier

        vectors = examples()
        principal, command = vectors['Principal'], vectors['research.create']
        second_delivery = deepcopy(command)
        second_delivery['message_id'] = new_id()
        gate = Barrier(2, timeout=5)
        with TemporaryDirectory() as tmp:
            dbpath = Path(tmp) / 'shared.sqlite3'
            # Distinct connections: this is SQLite contention, not a Python lock shared by clients.
            with SQLiteStateStore(dbpath) as a, SQLiteStateStore(dbpath) as b:
                def receive(store, envelope):
                    session = store.session(envelope['scope'], principal)
                    gate.wait()
                    return session.apply_envelope(envelope)

                with ThreadPoolExecutor(max_workers=2) as pool:
                    calls = [pool.submit(receive, store, env) for store, env in ((a, command), (b, second_delivery))]
                    first, second = (f.result(timeout=10) for f in calls)
                self.assertEqual(first, second)
                audit = a.session(command['scope'], principal)
                self.assertEqual(len(audit.list_outbox()), 1)
                self.assertEqual(audit.get_research(first['research_id'])['revision'], 1)
