#!/usr/bin/env python3
"""Real pinned SearXNG container, internal fake upstream, no external search/model."""
import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

REPO=Path(__file__).resolve().parents[1]
IMAGE="searxng/searxng@sha256:5ed0323b5f5f8701264ef65e239a2bd83cb57098f2b971fa30bf79c06eeae271"

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False,description=__doc__)
    parser.add_argument("--approve-disposable-ci",required=True,action="store_true")
    parser.parse_args()
    project="ares-stand-"+secrets.token_hex(8)
    env={k:v for k,v in os.environ.items() if k in {"PATH","HOME","USER","LOGNAME","LANG","LC_ALL","DOCKER_CONFIG","XDG_RUNTIME_DIR"}}
    with tempfile.TemporaryDirectory(prefix="ares-searxng-ci-") as td:
        root=Path(td);config=root/"searxng";config.mkdir(mode=0o700)
        st=config/"settings.yml"
        st.write_text("""use_default_settings:
  engines:
    keep_only: [ares-fixture]
general:
  debug: false
server:
  bind_address: "0.0.0.0"
  port: 8080
  secret_key: KEY
  limiter: false
  public_instance: false
  image_proxy: false
search:
  formats: [html, json]
engines:
  - name: ares-fixture
    engine: json_engine
    shortcut: arf
    categories: [general]
    disabled: false
    enable_http: true
    paging: false
    timeout: 3
    search_url: "http://search-fixture:8090/search?q={query}"
    results_query: results
    url_query: url
    title_query: title
    content_query: content
""".replace("KEY",secrets.token_hex(32)))
        st.chmod(0o644)
        env.update(COMPOSE_PROJECT_NAME=project,ARES_STAND_NATS_PASSWORD=secrets.token_hex(24),
                   ARES_SEARXNG_CONFIG_DIR=str(config))

        def run(*args,collect=False,timeout=1800,check=True):
            proc=subprocess.run(args,cwd=REPO,env=env,stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE if collect else None,
                                stderr=subprocess.DEVNULL if collect else None,check=check,timeout=timeout)
            if collect:return proc.stdout
            return proc.returncode

        base=["docker","compose","--project-name",project,"-f","compose.stand.yaml",
              "-f","compose.stand-live-service.yaml","-f","compose.stand-searxng.yaml",
              "-f","compose.stand-searxng-ci.yaml","--profile","operator","--profile","search"]
        def compose(*args,**kwargs):return run(*base,*args,**kwargs)

        try:
            cfg=json.loads(compose("config","--format","json",collect=True))
            for name in ("live-parser","searxng","search-fixture"):
                svc=cfg["services"][name]
                assert set(svc["networks"])=={"parser-search"} and not svc.get("ports"),"search service isolation"
            assert cfg["networks"]["parser-search"]["internal"] is True
            assert not cfg["services"]["live-parser"].get("volumes")
            assert cfg["services"]["searxng"]["image"]==IMAGE
            # Public image/dependency pulls only. Runtime network is internal.
            run("docker","pull",IMAGE)
            run("docker","build","--tag",project+"-operator",".")
            compose("up","--pull","never","--no-build","--detach","--wait","--wait-timeout","120","search-fixture","searxng")
            for service in ("search-fixture","searxng"):
                ids=compose("ps","-q",service,collect=True).decode().split();assert len(ids)==1
                nets=json.loads(run("docker","inspect",ids[0],"--format","{{json .NetworkSettings.Networks}}",collect=True))
                assert set(nets)=={project+"_parser-search"}
                ports=json.loads(run("docker","inspect",ids[0],"--format","{{json .HostConfig.PortBindings}}",collect=True))
                assert ports in (None,{})
            assert json.loads(run("docker","network","inspect",project+"_parser-search","--format","{{json .Internal}}",collect=True)) is True
            result=json.loads(compose("run","--rm","--no-deps","--pull","never","-T","--entrypoint","python","live-parser",
                "/opt/ares/tests/stand_searxng_container_check.py","probe",collect=True,timeout=180))
            assert result=={"searxng_actual_image_internal_query":True,"fake_upstream_queries":1,
                            "untrusted_reference_marked":True,"external_search_queries":0,"model_calls":0}
            print(json.dumps(result,sort_keys=True))
        finally:
            # Only the random disposable project/tag, never existing user services.
            compose("down","-v","--remove-orphans",check=False,timeout=180)
            run("docker","image","rm",project+"-operator",check=False,timeout=180)

if __name__=="__main__":main()
