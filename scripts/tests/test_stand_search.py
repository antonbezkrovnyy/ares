"""Actual host search lifecycle entry point, scripted Docker only."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import time
from unittest import TestCase, mock

SCRIPT=Path(__file__).resolve().parents[1]/"stand-pilot.py"
spec=importlib.util.spec_from_file_location("stand_pilot_search_test",SCRIPT)
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)
PROJECT="ares-stand-"+"a"*16
SOURCE="synthetic.audit"
IMAGE_ID="sha256:"+"d"*64
CID="e"*64
QUERY="Example Product public syslog reference"
FLAGS=["--delivery-v2","--disk-buffer","--control-profile"]

class SearchLauncherTests(TestCase):
    def setUp(self):
        td=TemporaryDirectory();self.addCleanup(td.cleanup);self.root=Path(td.name)/"stand";self.root.mkdir(mode=0o700)
        self.catalog=Path(td.name)/"catalog.json"
        self.catalog.write_bytes(p.json_bytes({"format":p.SEARCH_CATALOG,"max_queries":1,"max_results":2,
            "timeout_seconds":10,"max_response_bytes":4096,"max_result_chars":256,
            "topics":[{"id":"public.example","label":"Public example manual","public_query":QUERY}]}))
        self.catalog.chmod(0o600);self.sha=hashlib.sha256(self.catalog.read_bytes()).hexdigest()
        self.disk={"binding":"b"*64,"source":SOURCE,"max_bytes":536870912,"headroom_bytes":1073741824,
                   "vector_shutdown_seconds":60,"docker_stop_seconds":75}
        self.conf={"source":SOURCE,"listen":"127.0.0.1","port":5514,"trusted_private_link":False,
                   "batch_rows":8,"frame_bytes":4096,"vector_events":8,"idle_seconds":10,
                   "http_timeout_seconds":300,"retry_attempts":20,"local_processing_authorized":True}
        p.write_once(self.root/"pilot-v2-disk.json",p.json_bytes(self.conf))
        rendered=p.render(self.conf,v2=True,disk=self.disk)
        p.write_once(self.root/"pilot-vector-v2-disk.toml",rendered,mode=0o444)
        self.live={"project":PROJECT,"source":SOURCE,"policy_digest":"c"*64,"collector_config_sha256":hashlib.sha256(rendered).hexdigest(),
                   "generation_id":"00000000-0000-4000-8000-000000000001"}
        p.write_once(self.root/"pilot-live-service.json",p.json_bytes({"project":PROJECT,"source":SOURCE,"configured":True}))
        self.origin={"configured":True,"active":True,"source":SOURCE,"policy_digest":self.live["policy_digest"],
                     "generation_id":self.live["generation_id"],"collector_config_sha256":self.live["collector_config_sha256"],
                     "research_identity_mode":"per_occurrence_v1","scope":{"installation_id":"00000000-0000-4000-8000-000000000002",
                     "tenant_id":"00000000-0000-4000-8000-000000000003","environment_id":"00000000-0000-4000-8000-000000000004"},
                     "operator_id":"00000000-0000-4000-8000-000000000005","expires_at_epoch":int(time.time())+600,
                     "external_model_authorized":False}
        self.state={"running":False,"exists":False,"policy":None,"revoked":False}
        self.commands=[];self.input=[]
        for name,value in (("installation",lambda _: (PROJECT,"f"*48)),("live_receipt",lambda *_: self.live),
                           ("disk_policy",lambda *_: self.disk),("engine",lambda _:None),
                           ("pin_vector",lambda *a,**k:"timberio/vector@sha256:"+"a"*64),("run",self.fake_run),
                           ("search_worker_network",lambda *a,**k:None)):
            patch=mock.patch.object(p,name,side_effect=value);patch.start();self.addCleanup(patch.stop)
        patch=mock.patch.object(p.subprocess,"run",side_effect=self.admin);patch.start();self.addCleanup(patch.stop)

    def json(self,v):return json.dumps(v).encode()

    def admin(self,cmd,**kwargs):
        self.commands.append(cmd)
        assert kwargs["stdin"]==subprocess.DEVNULL
        assert QUERY not in str(cmd)
        if "ares_core.stand_live_origin" in cmd:return subprocess.CompletedProcess(cmd,0,self.json(self.origin))
        self.assertIn("ares_core.stand_live_search",cmd)
        if "revoke" in cmd:self.state["revoked"]=True
        return subprocess.CompletedProcess(cmd,0,self.json({"configured":True,"enabled":not self.state["revoked"],
            "policy_digest":self.state["policy"],"raw_egress_authorized":False}))

    def fake_run(self,cmd,**kw):
        self.commands.append(cmd)
        self.assertNotIn(QUERY,str(cmd))
        env=kw.get("env") or {}
        self.assertNotIn("MODEL_API_KEY",env)
        self.assertNotIn("PARSER_AI_API_KEY",env)
        if cmd[:3]==["docker","compose","version"]:return b"2.38.1"
        if cmd[:3]==["docker","volume","inspect"]:
            return (PROJECT if "compose.project" in cmd[-1] else "runtime-state").encode()
        if cmd[:3]==["docker","image","inspect"]:return IMAGE_ID.encode()
        if cmd[:2]==["docker","pull"]:self.assertEqual(cmd[-1],p.SEARCH_IMAGE);return None
        if cmd[:3]==["docker","network","inspect"]:return self.json(cmd[3].endswith("_parser-search"))
        if cmd[:2]==["docker","inspect"]:
            fmt=cmd[-1]
            return self.json({
                "{{json .Config.Labels}}":{"com.docker.compose.project":PROJECT,"com.docker.compose.service":"searxng"},
                "{{json .Image}}":IMAGE_ID,"{{json .HostConfig.PortBindings}}":None,"{{json .HostConfig.LogConfig.Type}}":"none",
                "{{json .Mounts}}":[{"Type":"bind","Source":str(self.root/p.SEARCH_CONFIG),"Destination":"/etc/searxng","RW":False}],
                "{{json .NetworkSettings.Networks}}":{PROJECT+"_parser-search":{},PROJECT+"_parser-search-egress":{}},
                "{{json .Config.Env}}":["SEARXNG_BASE_URL=http://searxng:8080/"],
                "{{json .State}}":{"Running":self.state["running"],"Health":{"Status":"healthy" if self.state["running"] else "unhealthy"}},
            }[fmt])
        self.assertEqual(cmd[:2],["docker","compose"])
        self.assertIn(str(p.REPO/"compose.stand-searxng.yaml"),cmd)
        self.assertIn("search",cmd)
        if "ps" in cmd:return CID.encode() if self.state["exists"] else b""
        if "up" in cmd:self.state.update(running=True,exists=True);return None
        if "stop" in cmd:self.state["running"]=False;return None
        if "smoke" in cmd:
            self.assertIn("live-parser",cmd);self.assertEqual(kw.get("input_bytes"),None)
            return self.json({"status":"results","result_count":1,"model_calls":0,"public_query_only":True})
        data=kw.get("input_bytes")
        self.assertIsInstance(data,bytes);self.input.append(data)
        policy=json.loads(data)
        self.assertEqual(policy["topics"][0]["public_query"],QUERY)
        self.assertEqual(policy["scope"],self.origin["scope"])
        self.assertEqual(policy["source"],SOURCE)
        self.assertTrue(policy["public_query_egress_authorized"])
        self.state["policy"]=hashlib.sha256(data).hexdigest()
        self.assertEqual(cmd[-1],self.state["policy"])
        return self.json({"configured":True,"enabled":True,"policy_digest":self.state["policy"],"raw_egress_authorized":False})

    def call(self,action,*args):
        return p.main([action,str(self.root),*FLAGS,*args])

    def test_explicit_provision_start_smoke_revoke_stop_and_no_raw_argv(self):
        args=["--catalog",str(self.catalog),"--catalog-sha256",self.sha,
              "--expires-at-epoch",str(self.origin["expires_at_epoch"]),"--approve-public-query-egress"]
        self.assertEqual(self.call("provision-live-search",*args),0)
        self.assertEqual(len(self.input),1)
        marker=json.loads((self.root/p.SEARCH_MARKER).read_bytes())
        self.assertEqual(marker["catalog_sha256"],self.sha)
        self.assertEqual((self.root/p.SEARCH_CONFIG).stat().st_mode&0o777,0o700)
        self.assertEqual((self.root/p.SEARCH_CONFIG/"settings.yml").stat().st_mode&0o777,0o644)
        self.assertNotIn(QUERY,str(marker))
        self.assertFalse(self.state["running"])
        self.assertEqual(self.call("provision-live-search",*args),0)
        self.assertEqual(self.input[0],self.input[1])
        self.assertEqual(self.call("start-live-search"),0)
        self.assertTrue(self.state["running"])
        self.assertEqual(self.call("smoke-live-search","--topic","public.example","--approve-public-query-smoke"),0)
        self.assertEqual(self.call("revoke-live-search","--approve"),0)
        self.assertEqual(self.call("stop-live-search","--approve"),0)
        self.assertFalse(self.state["running"])
        self.assertFalse(any("down" in x or "--force-recreate" in x for x in self.commands))


class SearchNetworkTests(TestCase):
    def test_existing_worker_without_both_networks_is_never_recreated(self):
        def compose(*args,**kwargs):return CID.encode()
        for names in ({PROJECT+"_live-provider-egress":{}},{PROJECT+"_parser-search":{}}):
            with mock.patch.object(p,"run",return_value=json.dumps(names).encode()):
                with self.assertRaisesRegex(p.PilotError,"pilot.search_worker_requires_explicit_recreate"):
                    p.search_worker_network(PROJECT,{},compose)
        both={PROJECT+"_live-provider-egress":{},PROJECT+"_parser-search":{}}
        with mock.patch.object(p,"run",side_effect=[json.dumps(both).encode(),b"true"]):
            p.search_worker_network(PROJECT,{},compose,require=True)
        with mock.patch.object(p,"run",side_effect=[json.dumps(both).encode(),b"false"]):
            with self.assertRaisesRegex(p.PilotError,"pilot.search_network_isolation"):
                p.search_worker_network(PROJECT,{},compose,require=True)
