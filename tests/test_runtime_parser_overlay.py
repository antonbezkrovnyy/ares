import hashlib,sqlite3,sys,subprocess
from unittest import TestCase,skipUnless,mock
from ares_core.contracts import canonical_json
from ares_core.f07_pilot import runtime_binary
from ares_core.stand_parser_round import ParserRound
from ares_core.runtime_parser_overlay import export_active,_attempt,projection,OverlayError
from ares_core import runtime_parser_overlay as overlay
from ares_core.runtime_retention import RetirementPolicy
from ares_core.runtime_delivery_horizon import HorizonPolicy
from test_stand_delivery_horizon import event,now
from test_stand_ingress import running,http,wire as http_wire
from test_stand_parser_round import ParserRoundTests,uid,wire
@skipUnless(runtime_binary(),'actual native Rust required')
class RuntimeParserOverlayTests(TestCase):
    setUp=ParserRoundTests.setUp;open=ParserRoundTests.open;upload=ParserRoundTests.upload;row=ParserRoundTests.row;negative=ParserRoundTests.negative;plan=ParserRoundTests.plan;peer=ParserRoundTests.peer
    def prepare_round(self,s,code,peer_code,activate):
        svc=ParserRound(s);p=self.plan(s,code,peer_code);rid=svc.approve(*wire(p),authorize=True)['receipt']['round_id'];svc.prepare(rid,authorize=True)
        calls=[];self.assertEqual(svc.run(rid,self.peer(p,calls),authorize=True)['receipt']['state'],'staged');self.assertEqual(svc.publish(rid,authorize=True)['receipt']['state'],'assembled')
        if activate:self.assertEqual(svc.activate(rid,authorize=True)['receipt']['state'],'active')
        return rid
    def test_hot_overlay_native_preview_never_completes_f07(self):
        self.policy_=self.policy
        with self.open() as s:
            self.prepare_round(s,106023,106100,True);first=ParserRound(s).active_parser_pin()
            second_round=self.prepare_round(s,106100,106023,False)
            hp=HorizonPolicy(RetirementPolicy(s.scope,s.source,s.operator_id,120,128),600,2)
        p=self.folder/'horizon.json';body,sha=wire(hp.body());p.write_bytes(body);p.chmod(0o600)
        r=subprocess.run([sys.executable,'-m','ares_core.stand_delivery_horizon','--root',str(self.root),'--runtime',str(self.binary),'--policy',str(p),'--policy-sha256',sha,'--approve-v2-expiring-delivery-horizon','--approve-discard-unexported-complete'],capture_output=True,timeout=30)
        self.assertEqual(r.returncode,0,r.stdout)
        with self.open() as s:
            with self.assertRaises(OverlayError):export_active(s,expected_overlay_id=None,operation_id=uid(),authorize=False)
            op=uid();receipt=export_active(s,expected_overlay_id=None,operation_id=op,authorize=True);self.assertEqual(receipt['pin'],first);self.assertEqual(export_active(s,expected_overlay_id=None,operation_id=op,authorize=True),receipt)
        with running(self.root,v2=True) as (port,logs):
            first_raw=self.row(106023,81)['raw'].encode();first_event=event(now(),first_raw)
            self.assertEqual(http(port,http_wire([first_event]),path='/v2/events')[0],200)
            self.assertEqual(http(port,http_wire([first_event]),path='/v2/events')[0],200)
            with self.open() as s:
                oid=s.flow.db.execute('SELECT id FROM obs WHERE upload=?',(first_event['id'],)).fetchone()[0]
                ob=s.observation(oid);self.assertEqual(ob['outcome'],'unknown_format');self.assertEqual(ob['pin'],self.pin);self.assertEqual(_attempt(s.flow.db,oid)['state'],'unique_match');self.assertEqual(_attempt(s.flow.db,oid)['present_captures'],4)
                self.assertNotIn(first_raw,canonical_json(_attempt(s.flow.db,oid)))
                raw=self.row(106100,82)['raw'].encode();birth=now();pending=event(birth,raw)
                r=s.flow._intake_record(s.scope,s.source,pending['id'],0,raw,len(raw),hashlib.sha256(raw).hexdigest(),None,delivery_time_ms=birth)
                pending_oid=r['observation_id'];self.assertEqual(_attempt(s.flow.db,pending_oid)['overlay_id'],first['overlay_id'])
                raw2=b'old writer synthetic';birth2=now();e2=event(birth2,raw2)
                with mock.patch.object(overlay,'bind',return_value=None),self.assertRaises(sqlite3.IntegrityError):
                    s.flow._intake_record(s.scope,s.source,e2['id'],0,raw2,len(raw2),hashlib.sha256(raw2).hexdigest(),None,delivery_time_ms=birth2)
                self.assertIsNone(s.flow.db.execute('SELECT id FROM obs WHERE upload=?',(e2['id'],)).fetchone())
                svc=ParserRound(s);self.assertEqual(svc.activate(second_round,authorize=True)['receipt']['state'],'active');second=svc.active_parser_pin();self.assertNotEqual(second,first)
                with self.assertRaises(OverlayError):export_active(s,expected_overlay_id=None,operation_id=uid(),authorize=True)
                export_active(s,expected_overlay_id=first['overlay_id'],operation_id=uid(),authorize=True)
                self.assertEqual(s.recover_initial(),1)
                self.assertEqual(_attempt(s.flow.db,pending_oid)['state'],'unknown_format');self.assertEqual(_attempt(s.flow.db,pending_oid)['overlay_id'],first['overlay_id']);self.assertEqual(s.observation(pending_oid)['outcome'],'unknown_format')
            new=event(now(),self.row(106100,84)['raw'].encode());self.assertEqual(http(port,http_wire([new]),path='/v2/events')[0],200)
        with self.open() as s:
            oid=s.flow.db.execute('SELECT id FROM obs WHERE upload=?',(new['id'],)).fetchone()[0];self.assertEqual(s.observation(oid)['outcome'],'unknown_format');self.assertEqual(_attempt(s.flow.db,oid)['state'],'unique_match');self.assertEqual(_attempt(s.flow.db,oid)['overlay_id'],second['overlay_id'])
            self.assertEqual(s.active_pin(),self.pin)
            out=projection(s.flow.db,canonical_json(s.scope),s.source);self.assertEqual(out['hot_attempts_by_state'],{'unique_match':2,'unknown_format':1});self.assertFalse(out['normalization_authority'])
            with s.session.atomic() as db:self.assertEqual(db.execute('SELECT count(*) FROM f04_call').fetchone()[0],8)
