"""Fresh installer optional search policy approvals, no side effects."""
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest import TestCase

SCRIPT=Path(__file__).resolve().parents[1]/"install-ares-ubuntu.sh"

class SearchInstallerTests(TestCase):
    def setUp(self):
        td=TemporaryDirectory();self.addCleanup(td.cleanup);self.file=Path(td.name)/"catalog.json"
        self.catalog={"format":"ares.parser.searxng.catalog/1","max_queries":1,"max_results":2,
                      "timeout_seconds":10,"max_response_bytes":4096,"max_result_chars":256,
                      "topics":[{"id":"public.example","label":"Public example manual","public_query":"Example Product public syslog reference"}]}
        self.write()

    def write(self):
        body=json.dumps(self.catalog,sort_keys=True,separators=(",",":")).encode()
        self.file.write_bytes(body);self.file.chmod(0o600);self.sha=hashlib.sha256(body).hexdigest()

    def plan(self,*args,ok=True):
        p=subprocess.run(["bash",str(SCRIPT),"--release","v0.1.0","--source-commit","a"*40,
                          "--approve-fresh-install","--approve-persistent-raw-buffer","--dry-run",*args],
                         capture_output=True,text=True)
        self.assertEqual(p.returncode,0 if ok else 1,p.stdout+p.stderr)
        self.assertNotIn(self.catalog["topics"][0]["public_query"],p.stdout+p.stderr)
        return p.stdout

    def test_exact_private_catalog_and_explicit_public_egress(self):
        opts=["--search-catalog",str(self.file),"--search-catalog-sha256",self.sha,"--approve-public-query-egress"]
        self.plan(*opts,ok=False)
        self.plan("--approve-live-neuraldeep",*opts[:-1],ok=False)
        plan=self.plan("--approve-live-neuraldeep",*opts)
        self.assertIn("live_search=1",plan)
        self.assertIn("search_catalog_sha256="+self.sha,plan)
        self.assertIn("No changes made",plan)
        self.file.chmod(0o644)
        self.plan("--approve-live-neuraldeep",*opts,ok=False)
        self.file.chmod(0o600)
        self.catalog["topics"][0]["public_query"]="password=unsafe-private-value"
        self.write()
        self.plan("--approve-live-neuraldeep",*opts,ok=False)
        opts[3]=self.sha
        self.plan("--approve-live-neuraldeep",*opts,ok=False)
