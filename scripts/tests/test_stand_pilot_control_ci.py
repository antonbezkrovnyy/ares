"""Offline checks for the hosted 10 EPS fixture's fail-closed verdicts."""
import importlib.util
import io
import json
from pathlib import Path
from contextlib import redirect_stdout,closing
import socket
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event,Thread
from unittest import TestCase
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('unified_ci',Path(__file__).resolve().parents[1]/'stand-pilot-control-ci.py')
ci=importlib.util.module_from_spec(spec);spec.loader.exec_module(ci)


class UnifiedLoadFixtureTests(TestCase):
    def test_running_requires_exact_inspect_not_docker_ps(self):
        cid='a'*64
        valid=f'{cid} running true false false 0 0 2027-01-02T00:00:00Z\n'
        result=ci.exact_running(lambda *args:valid.encode(),{'live-parser':cid})
        self.assertEqual(result['live-parser']['restarts'],0)
        changed=valid.replace(' 0 0 ',' 0 1 ')
        self.assertNotEqual(ci.exact_running(lambda *args:changed.encode(),{'live-parser':cid}),result)
        for bad in (valid.replace('running true false','restarting true true'),
                    valid.replace('false false 0','false true 137'),
                    valid+valid,''):
            with self.assertRaises(RuntimeError):ci.exact_running(lambda *args:bad.encode(),{'live-parser':cid})

    def test_no_model_and_fake_proofs_are_not_missing_or_unknown(self):
        none=dict.fromkeys(('f04_call','provider_egress_handoff','stand_live_parser_job','stand_live_raw_candidate'),0)
        ci.require_zero_model(none)
        for bad in ({}, {**none,'f04_call':1}, {**none,'f04_call':False}):
            with self.assertRaises(RuntimeError):ci.require_zero_model(bad)
        good={'jobs':{'staged':2},'candidates':{'staged':2},'publications':{'provisional_published':1,'reused_existing_lexical':1},'calls':{'settled':8},'handoffs':8,'proven':2,'manifests':2,'preview_unique':1,'raw_cursor':3,'feedback_cursor':3,'failure_high':3}
        self.assertTrue(ci.fake_proved(good,preview=True))
        self.assertFalse(ci.fake_proved({**good,'raw_cursor':2},preview=True))
        self.assertFalse(ci.fake_proved({**good,'preview_unique':0},preview=True))
        self.assertFalse(ci.fake_proved({**good,'handoffs':0}))
        with self.assertRaisesRegex(RuntimeError,'fake_effect_not_confirmed'):
            ci.fake_proved({**good,'jobs':{'needs_reconcile':2},'handoffs':0})

    def test_readonly_progress_counts_only_unknown_preview_and_exact_accounting(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            with closing(sqlite3.connect(root/'state.db')) as db:
                db.executescript('''CREATE TABLE stand_live_parser_job(state TEXT);
                    CREATE TABLE stand_live_raw_candidate(receipt TEXT);
                    CREATE TABLE stand_live_provisional(body TEXT);
                    CREATE TABLE f04_call(state TEXT);
                    CREATE TABLE provider_egress_handoff(call TEXT);
                    CREATE TABLE stand_live_raw_manifest(id INTEGER);
                    CREATE TABLE stand_live_raw_policy(cursor INTEGER);
                    CREATE TABLE k06_cursors(seq INTEGER);
                    INSERT INTO stand_live_raw_policy VALUES(3);
                    INSERT INTO k06_cursors VALUES(3);''')
                db.executemany('INSERT INTO stand_live_parser_job VALUES(?)',[('staged',)]*2)
                db.executemany('INSERT INTO stand_live_raw_candidate VALUES(?)',[(json.dumps({'state':'staged','trace':{'witness_verified':True,'settled_calls':4,'possible_handoffs':4}}),)]*2)
                db.executemany('INSERT INTO stand_live_provisional VALUES(?)',[(json.dumps({'state':s}),) for s in ('provisional_published','reused_existing_lexical')])
                db.executemany('INSERT INTO f04_call VALUES(?)',[('settled',)]*8)
                db.executemany('INSERT INTO provider_egress_handoff VALUES(?)',[(str(i),) for i in range(8)])
                db.executemany('INSERT INTO stand_live_raw_manifest VALUES(?)',[(i,) for i in range(2)])
                db.commit()
            with closing(sqlite3.connect(root/'runtime.db')) as db:
                db.executescript('''CREATE TABLE research_failures(seq INTEGER);
                    INSERT INTO research_failures VALUES(1),(2),(3);
                    CREATE TABLE obs(id TEXT,outcome TEXT);
                    INSERT INTO obs VALUES('known','complete'),('unknown','unknown_format');
                    CREATE TABLE parser_preview_attempt(observation TEXT,state TEXT);
                    INSERT INTO parser_preview_attempt VALUES('known','unique_match'),('unknown','unique_match');
                ''')
            output=io.StringIO()
            with redirect_stdout(output):
                exec(ci._PROGRESS.replace('/var/lib/ares',str(root)),{})
            progress=json.loads(output.getvalue())
            self.assertEqual(progress['preview_unique'],1)
            self.assertTrue(ci.fake_proved(progress,preview=True))

    def test_paced_sender_real_loopback_frames_no_burst(self):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0));listener.listen()
            got=[]
            def drain():
                with listener.accept()[0] as peer:
                    with peer.makefile('rb') as f:got.extend(f.readlines())
            t=Thread(target=drain);t.start()
            try:
                with patch.object(ci,'LOAD_EPS',20):
                    sent,elapsed=ci.paced_known(listener.getsockname()[1],b'user='+ci.MARKER,Event(),5)
                self.assertEqual(sent,5);self.assertGreaterEqual(elapsed,4/20)
            finally:t.join(5)
            self.assertFalse(t.is_alive())
            self.assertEqual(got,[b'user='+ci.MARKER+b'-'+str(i).encode()+b'\n' for i in range(5)])

    def test_load_and_persistent_offset_expected_counts(self):
        r={'retirement':{'accepted_lifetime':ci.LOAD_ROWS+1,'retired_complete':0},
           'latest_outcomes':{'complete':ci.LOAD_ROWS,'unknown_format':1},
           'delivery_horizon':{'stale_delivery_attempts':0}}
        payload=json.dumps({'snapshot':{'runtime':r,'feedback':{'occurrences':{'awaiting_plan':1},'unconsumed_failure_journal_entries':0}}}).encode()
        with patch.object(ci.F,'dashboard',return_value=(200,payload)):
            ci.wait_known_load('synthetic',lambda:None,complete_expected=ci.LOAD_ROWS,unknown_expected=1)
            ci.F.wait_for_counts('synthetic',v2=True,complete_count=ci.LOAD_ROWS)
