
import importlib.util,json,unittest
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('stand_monitoring',Path(__file__).resolve().parents[1]/'stand-monitoring.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class MonitorTests(unittest.TestCase):
    def config(self):
        return {'format':'ares.monitoring/1','project':'ares-stand-'+'a'*16,'port':3000,'listen':'127.0.0.1','access_ip':'127.0.0.1','protocol':'http','retention_days':3,'retention_bytes':268435456}
    def test_public_plaintext_rejected_and_explicit_tls(self):
        c=self.config();self.assertEqual(m.validate_config(c,c['project']),c)
        with self.assertRaises(m.MonitorError):m.validate_config({**c,'listen':'192.0.2.1','access_ip':'192.0.2.1'},c['project'])
        self.assertEqual(m.validate_config({**c,'listen':'192.0.2.1','access_ip':'192.0.2.1','protocol':'https'},c['project'])['protocol'],'https')
    def test_password_never_default(self):
        self.assertEqual(m.password_bytes(b'ABCD123456789xyz\n'),b'ABCD123456789xyz')
        for b in (b'admin',b'a'*129,b'a'*16+b'\nSECRET'):
            with self.assertRaises(m.MonitorError):m.password_bytes(b)
    def test_container_network_and_ports_and_no_socket(self):
        c=self.config();pins={'operator':{'id':'sha256:'+'1'*64}}
        state={'status':'running','running':True,'restarting':False,'restarts':0,'exit':0,'image':pins['operator']['id'],'ports':{},'actual_ports':{'9464/tcp':None},'user':'65532:65532','mounts':[{'Destination':'/var/lib/ares','Name':c['project']+'_runtime-state','RW':False}],'networks':{c['project']+'-monitoring_metrics-internal':{}}}
        with patch.object(m,'docker',return_value=json.dumps(state).encode()):self.assertTrue(m.container_state('a'*64,'metrics',c,pins)['running'])
        for bad in ({**state,'ports':{'9464/tcp':[{'HostIp':'0.0.0.0','HostPort':'9464'}]}},{**state,'mounts':state['mounts']+[{'Destination':'/var/run/docker.sock'}]},{**state,'mounts':[{'Destination':'/var/lib/ares','Name':c['project']+'_runtime-state','RW':True}]}):
            with patch.object(m,'docker',return_value=json.dumps(bad).encode()),self.assertRaises(m.MonitorError):m.container_state('a'*64,'metrics',c,pins)
    def test_grafana_requested_mapping_is_not_actual_mapping(self):
        c=self.config();pins={'grafana':{'id':'sha256:'+'1'*64}}
        binding={'3000/tcp':[{'HostIp':'127.0.0.1','HostPort':'3000'}]}
        prefix=c['project']+'-monitoring_'
        state={'status':'running','running':True,'restarting':False,'restarts':0,'exit':0,'image':pins['grafana']['id'],
               'ports':binding,'actual_ports':binding,'user':'472:472','mounts':[],
               'networks':{prefix+'metrics-internal':{},prefix+'grafana-ui':{}}}
        with patch.object(m,'docker',return_value=json.dumps(state).encode()):
            self.assertTrue(m.container_state('a'*64,'grafana',c,pins)['running'])
        cases=[
            ({**state,'actual_ports':{'3000/tcp':None}},'container_published_ports'),
            ({**state,'actual_ports':{'3000/tcp':[{'HostIp':'0.0.0.0','HostPort':'3000'}]}},'container_published_ports'),
            ({**state,'actual_ports':{'3000/tcp':[{'HostIp':'127.0.0.1','HostPort':'3001'}]}},'container_published_ports'),
            ({**state,'networks':{prefix+'metrics-internal':{}}},'container_network'),
            ({**state,'networks':{**state['networks'],'default':{}}},'container_network'),
            ({**state,'user':'0:0'},'container_user')]
        for bad,reason in cases:
            with patch.object(m,'docker',return_value=json.dumps(bad).encode()),self.assertRaises(m.MonitorError) as exc:
                m.container_state('a'*64,'grafana',c,pins)
            self.assertEqual(exc.exception.reason,reason)
        # A stopped existing container doesn't have an operating NAT yet.
        stopped={**state,'status':'exited','running':False,'actual_ports':None}
        with patch.object(m,'docker',return_value=json.dumps(stopped).encode()):
            self.assertFalse(m.container_state('a'*64,'grafana',c,pins)['running'])

    def test_ui_bridge_only_grafana_and_private_scrape_membership(self):
        c=self.config();ids={'metrics':'a'*64,'prometheus':'b'*64,'grafana':'c'*64}
        private={'internal':True,'driver':'bridge','containers':{v:{} for v in ids.values()}}
        ui={'internal':False,'driver':'bridge','containers':{ids['grafana']:{}}}
        with patch.object(m,'docker',side_effect=[json.dumps(x).encode() for x in (private,ui)]) as docker:
            m.verify_networks(c,ids)
            self.assertIn(c['project']+'-monitoring_metrics-internal',docker.call_args_list[0].args)
            self.assertIn(c['project']+'-monitoring_grafana-ui',docker.call_args_list[1].args)
        for bad in ({**ui,'internal':True},{**ui,'containers':{**ui['containers'],ids['prometheus']:{}}}):
            with patch.object(m,'docker',side_effect=[json.dumps(x).encode() for x in (private,bad)]),self.assertRaises(m.MonitorError):m.verify_networks(c,ids)

    def test_closed_readiness_diagnostic_does_not_repeat_exception(self):
        states={k:{'state':'running','running':True} for k in m.SERVICES}
        ids={k:k for k in m.SERVICES}
        with patch.object(m,'service_ids',return_value=ids),patch.object(m,'container_state',side_effect=lambda cid,*_:states[cid]),patch.object(m,'verify_networks'),patch.object(m,'verify_api',side_effect=ConnectionRefusedError('PRIVATE_SECRET')):
            report,ready=m.status(Path('/unused'),self.config(),{},b'PRIVATE_PASSWORD')
        self.assertFalse(ready)
        self.assertEqual(report['failure_reason'],'grafana_connect_refused')
        self.assertNotIn('PRIVATE',json.dumps(report))

    def test_query_must_be_real_up_and_anonymous_denied(self):
        c=self.config();res=[(200,b'{"database":"ok"}'),(401,b''),(200,b'{"dashboard":{"uid":"ares-operations"}}'),(200,b'{"url":"http://prometheus:9090"}'),(200,b'{"status":"success","data":{"result":[{"value":[1,"1"]}]}}')]
        with patch.object(m,'api',side_effect=res):self.assertTrue(m.verify_api(Path('/unused'),c,b'private')['prometheus_scrape_up'])
        for wrong in [(1,(200,b'{}')),(4,(200,b'{"status":"success","data":{"result":[]}}'))]:
            i,v=wrong;bad=list(res);bad[i]=v
            with patch.object(m,'api',side_effect=bad),self.assertRaises(m.MonitorError):m.verify_api(Path('/unused'),c,b'private')
    def test_dashboard_actual_metrics(self):
        dashboard=json.loads((m.REPO/'monitoring/grafana/ares-operations.json').read_text())
        self.assertEqual(dashboard['uid'],'ares-operations')
        expr=' '.join(t['expr'] for panel in dashboard['panels'] for t in panel['targets'])
        for k in ('ares_ops_live_jobs','ares_ops_parser_preview_attempts','ares_ops_feedback_occurrences','ares_ops_model_calls_by_state','ares_ops_runtime_outcomes','up{job="ares"}'):self.assertIn(k,expr)

    def test_asset_receipt_pins_dashboard_and_plan(self):
        c=self.config();r=m.asset_receipt(c)
        self.assertIn('monitoring/grafana/ares-operations.json',r['assets'])
        self.assertNotEqual(r,m.asset_receipt({**c,'retention_days':4}))
