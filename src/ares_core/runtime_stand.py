"""Persistent, single-operator local ARES stand; no network data plane or model route.

S15 file intake uses the actual bounded F07 RuntimeFlow and Rust CLI. K06 consumes
only durable failed-attempt references. Native owner-approved baseline admission
is distinct from the K01-backed research/replay authority. NATS is optional,
bounded control-plane outbox delivery, not transport for raw log lines.
"""
from __future__ import annotations

import argparse
import asyncio
from contextlib import ExitStack, contextmanager
from dataclasses import asdict
import hashlib
import os
from pathlib import Path
import stat
import sys
from urllib.parse import urlsplit
from uuid import uuid4

from .bundle_registry import BundleError, BundleRegistry
from .contracts import canonical_json, content_digest, load_json, validate_id, validate_scope
from .domains.rules import RuleSet, token
from .f07_pilot import RustRuntime, runtime_binary as discover_runtime
from .nats_transport import DeliveryPolicy, JetStreamTransport, OutboxPublisher, ScopedRoute, TransportError
from .research_reconcile import ResearchReconciler, TaskPlan
from .runtime_flow import BufferLimit, FlowError, FlowBusy, FlowPolicy, RuntimeFlow, StreamProtocolFault, _validate_result, sqlite_busy
from .runtime_stream import StreamPool, StreamProtocolError, StreamTransportError
from . import runtime_stream_guard as stream_guard
from .state import SQLiteStateStore
from .temporal_adapter import ActivityBackend, Binding, workflow_id

FORMAT = "ares.local.stand/1.0.0"
RETIREMENT_FORMAT = "ares.local.stand/2.0.0"
HORIZON_FORMAT = "ares.local.stand/3.0.0"
CHANNEL = "stand-control"
CONFIG = "stand.json"
_FILES=("bundles.db","runtime.db","state.db",".operator.lock")
_DEFAULT=FlowPolicy(installation=BufferLimit(100,409_600),tenant=BufferLimit(100,409_600),source=BufferLimit(100,409_600),
                    ttl_seconds=3600,max_input_bytes=4096,max_batch=100,max_event_bytes=65536,overflow="backpressure",
                    max_observations=1000,max_attempts_per_observation=4,max_output_operations=32)
_BROKER_POLICY=DeliveryPolicy(max_messages=1000,max_bytes=8*1024*1024,max_message_bytes=64*1024,max_age=24*3600,
                              max_consumers=8,max_ack_pending=8,max_waiting=8,ack_wait=30,io_timeout=5,fetch_timeout=1)


class StandError(ValueError):
    """Stable operator-safe failure; never contains input records or credentials."""


def _need(ok, code):
    if not ok:
        raise StandError(code)


def _id():
    return str(uuid4())


def _private_dir(path):
    st=path.lstat()
    _need(stat.S_ISDIR(st.st_mode) and not path.is_symlink() and st.st_uid==os.getuid() and not st.st_mode&0o077,
          "stand.private_directory_required")
    return path


def _owned_file(path, *, create=False, writable=True, transient_sidecar=False):
    flags=(os.O_RDWR if writable else os.O_RDONLY)|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)
    if create:
        flags|=os.O_CREAT|os.O_EXCL
    fd=os.open(path,flags,0o600)
    try:
        st=os.fstat(fd)
        # SQLite may unlink a WAL/SHM/journal after we open its descriptor.
        # Only an explicitly optional sidecar can vanish; ordinary files still
        # require exactly one link and all other privacy checks remain strict.
        linked=st.st_nlink==1 or (transient_sidecar and st.st_nlink==0)
        _need(stat.S_ISREG(st.st_mode) and linked and st.st_uid==os.getuid() and not st.st_mode&0o077,
              "stand.private_file_required")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _check_db_files(root):
    for name in _FILES[:-1]:
        os.close(_owned_file(root/name))
        for suffix in ("-wal","-shm","-journal"):
            # Ingress and detached workers connect without the owner lock.
            # A concurrent legitimate last SQLite close can unlink a sidecar
            # at any instant. Absence isn't corruption; an unsafe existing
            # object (including symlink, hardlink or non-private mode) is.
            try:fd=_owned_file(root/(name+suffix),transient_sidecar=True)
            except FileNotFoundError:continue
            os.close(fd)


def _read_json(path, max_bytes=2*1024*1024, *, private=False):
    fd=_owned_file(path,writable=False) if private else os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        _need(stat.S_ISREG(st.st_mode) and st.st_size<=max_bytes,"stand.input_file_limit")
        raw=f.read(max_bytes+1)
    _need(len(raw)<=max_bytes,"stand.input_file_limit")
    try:
        return load_json(raw)
    except ValueError:
        raise StandError("stand.invalid_json") from None


def _lock(root, *, create=False, writable=True):
    try:
        import fcntl
    except ImportError:
        raise StandError("stand.local_lock_unsupported") from None
    _need(not create or writable,"stand.local_lock_unsupported")
    fd=_owned_file(root/".operator.lock",create=create,writable=writable)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        return fd
    except OSError:
        os.close(fd)
        raise StandError("stand.busy") from None


def _policy(p):
    _need(isinstance(p,FlowPolicy) and all(getattr(p,k) is not None for k in
          ("max_observations","max_attempts_per_observation","max_output_operations")), "stand.explicit_capacity")
    # F05/Rust has a 4096-byte input representation limit. FlowPolicy already
    # enforces the 8 MiB batch-document bound. Other retention/metadata/cost
    # limits are an explicit operator decision, not inferred production caps.
    _need(p.max_input_bytes<=4096,"stand.f05_input_limit")
    return p


def _decode_config(value):
    keys={"format","scope","source","operator_id","policy","runtime_sha256"}
    _need(type(value) is dict and set(value) in (keys,keys|{"runtime_stream"}) and value["format"] in {FORMAT,RETIREMENT_FORMAT,HORIZON_FORMAT},
          "stand.config_invalid")
    if "runtime_stream" in value:
        try:
            marker=stream_guard.validate_marker(value["runtime_stream"]);q=marker["policy"]
            _need(all(q[k]==value[k] for k in ("scope","source","operator_id","runtime_sha256")),"runtime.stream_mode_mismatch")
        except (ValueError,TypeError,KeyError):raise StandError("stand.config_invalid") from None
    scope=validate_scope(value["scope"]); operator=validate_id(value["operator_id"])
    _need(token(value["source"]), "stand.source_invalid")
    p=value["policy"]
    _need(type(p) is dict and set(p)==set(asdict(_DEFAULT)), "stand.config_invalid")
    try:
        p=FlowPolicy(**{**p,**{k:BufferLimit(**p[k]) for k in ("installation","tenant","source")}})
    except (TypeError,ValueError):
        raise StandError("stand.config_invalid") from None
    return scope,value["source"],operator,_policy(p),_native_id(value["runtime_sha256"])


def _binary_digest(binary):
    # Stream the installed executable rather than retaining binary bytes or its
    # path in operator reports. A different executable requires a new explicit
    # installation/upgrade decision; this stand never silently swaps it.
    digest=hashlib.sha256()
    with Path(binary).open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):
            digest.update(chunk)
    return digest.hexdigest()


def _native_id(value):
    _need(type(value) is str and len(value)==64 and all(c in "0123456789abcdef" for c in value),"stand.bundle_id")
    return value


def _verify_event_artifact(result, bundle):
    """Check complete event membership and provenance in the admitted IR.

    The pinned Rust evaluator decides applicability and actual values. This
    independent stand check proves the emitted mapping/capture identities,
    including graph paths and typed chain steps; it never guesses whether an
    optional module should have applied or reparses source data.
    """
    if result.get("outcome")!="complete":
        return
    event=result.get("event")
    _need(type(event) is dict,"stand.event_rule_pin")
    artifact=bundle["artifact"]
    matches=[t for t in artifact["taxonomies"] if t["ref"]==event.get("taxonomy")]
    _need(len(matches)==1,"stand.event_taxonomy_pin")
    t=matches[0]
    multi="modules" in t
    from .normalization_chain import CHAIN_OUTPUT_SCHEMA, step_lineage
    from .domains.rules import typed_module_value, parser_capture_path
    normalizers=[n for n in artifact["normalizers"] if n["ref"]==event.get("normalization")]
    _need(len(normalizers)==1,"stand.event_normalization_pin")
    n=normalizers[0];chain="chain_policy" in n
    parsers=[p for p in artifact["parsers"] if p["ref"]==event.get("parser")]
    _need(len(parsers)==1 and t["normalization"]==n["ref"] and n["parser"]==event.get("parser"),
          "stand.event_rule_pin")
    parser=parsers[0];graph=parser["codec"]=="component-graph"
    _need(event.get("source")==parser["source"] and event.get("capture_schema")==parser["capture_schema"]==n["capture_schema"]
          and event.get("class_version")==t["class_version"] and type(event.get("core")) is dict
          and event["core"].get("class")==t["class_id"] and result.get("matched_parsers")==[parser["ref"]]
          and event.get("rules_digest")==bundle["manifest"]["rules_digest"],"stand.event_rule_pin")
    _need(event.get("schema_version")==(CHAIN_OUTPUT_SCHEMA if chain else "1.1.0" if multi else "1.0.0"),"stand.event_schema_pin")
    fields={f["name"]:f for f in n["fields"]}
    captures={c["name"]:c for c in parser["captures"]}
    lineage=event.get("lineage")
    _need(type(lineage) is dict,"stand.event_lineage_pin")
    expected_paths=set()

    def verify_path(key, field, *, module_ref=None, code="stand.event_lineage_pin"):
        f=fields.get(field)
        _need(f is not None and f["capture"] in captures,code)
        expected={"parser":parser["ref"],"normalization":n["ref"],"taxonomy":t["ref"],
                  "capture":f["capture"],"operation":f["operation"],
                  "path":parser_capture_path(parser,captures[f["capture"]]["key"])}
        if chain:
            expected["chain"]=step_lineage(n,f)
        if module_ref is not None:
            expected["module_definition"]=module_ref
        _need(lineage.get(key)==expected,code)
        expected_paths.add(key)

    if graph or chain:
        code="stand.event_chain_pin" if chain else "stand.event_graph_pin"
        for role,field in t["core"].items():verify_path("core."+role,field,code=code)
        verify_path("core.class",t["condition"]["field"],code=code)
    modules=event.get("modules")
    if not multi:
        # Legacy mixed-bundle event retains the exact old mapping module and
        # unqualified paths. For graph/chain output independently verify each
        # actual value's admitted field/capture path, not just module identity.
        _need(type(modules) is list and len(modules)==1 and type(modules[0]) is dict and
              (modules[0].get("id"),modules[0].get("version"))==(t["module"]["id"],t["module"]["version"]),
              "stand.event_module_pin")
        if graph or chain:
            specs={f["name"]:f for f in t["module"]["fields"]}
            emitted=modules[0].get("fields")
            _need(type(emitted) is dict and set(emitted)<=specs.keys() and
                  all(not f["required"] or f["name"] in emitted for f in specs.values()),"stand.event_module_pin")
            for name,value in emitted.items():
                f=specs[name]
                _need(typed_module_value(f["type"],value),"stand.event_module_pin")
                verify_path("module."+name,f["field"],code=code)
            _need(set(lineage)==expected_paths,code)
        return
    definitions={_json_ref(m["ref"]):m for m in artifact["module_definitions"]}
    bindings={_json_ref(a["module_ref"]):a for a in t["modules"]}
    _need(len(bindings)==len(t["modules"]) and set(bindings)<=definitions.keys(),"stand.event_module_pin")
    _need(type(modules) is list and all(type(m) is dict and "definition_ref" in m for m in modules),"stand.event_module_pin")
    actual=[_json_ref(m["definition_ref"]) for m in modules]
    _need(len(actual)==len(set(actual)) and set(actual)<=bindings.keys() and
          all(not a["required"] or key in actual for key,a in bindings.items()),"stand.event_module_pin")
    for module,key in zip(modules,actual):
        definition=definitions[key]; attachment=bindings[key]
        _need((module.get("id"),module.get("version"))==(definition["ref"]["id"],definition["ref"]["version"]),
              "stand.event_module_pin")
        emitted=module.get("fields")
        _need(type(emitted) is dict and bool(emitted),"stand.event_module_pin")
        specs={f["name"]:f for f in definition["fields"]}
        slots={s["name"]:s for s in definition["slots"]}
        by_slot={b["slot"]:b["field"] for b in attachment["bindings"]}
        _need(set(emitted)<=specs.keys() and all(not f["required"] or f["name"] in emitted for f in specs.values()),
              "stand.event_module_pin")
        for name,value in emitted.items():
            slot=specs[name]["slot"]
            _need(typed_module_value(slots[slot]["type"],value),"stand.event_module_pin")
            verify_path("module/"+module["id"]+"/"+name,by_slot[slot],module_ref=definition["ref"],
                        code="stand.event_chain_pin" if chain else "stand.event_module_pin")
    if graph or chain:
        _need(set(lineage)==expected_paths,"stand.event_lineage_pin")


def _json_ref(value):
    return canonical_json(value).decode()


def _evaluate_stream(pool,artifact,pin,raw,scope,source,observation_id,max_event_bytes):
    try:
        result=pool.evaluate(pin,artifact,[{"scope":scope,"source":source,"observation_id":observation_id,"raw":raw}])[0]
    except StreamTransportError:raise FlowBusy("runtime.stream_transport") from None
    except StreamProtocolError:raise StreamProtocolFault() from None
    try:
        _verify_event_artifact(result,artifact)
        _validate_result(result,pin,scope,source,observation_id,max_event_bytes)
    except Exception:
        pool.poison()
        raise StreamProtocolFault() from None
    return result


class RuntimeStand:
    """An operator holds a local private root/lock for the duration of each command."""
    @classmethod
    def create(cls,root,source,*,policy=None,scope=None,runtime_binary=None,max_observations=None,demo_profile=False):
        root=Path(root)
        _need(token(source),"stand.source_invalid")
        _need(type(demo_profile) is bool and (policy is not None or demo_profile), "stand.explicit_policy_required")
        policy=policy or _DEFAULT
        if max_observations is not None:
            from dataclasses import replace
            policy=replace(policy,max_observations=max_observations)
        policy=_policy(policy)
        scope=validate_scope(scope or {k:_id() for k in ("installation_id","tenant_id","environment_id")})
        binary=discover_runtime(runtime_binary)
        _need(binary is not None and binary.is_file() and os.access(binary,os.X_OK),"stand.rust_required")
        if root.exists():
            _private_dir(root)
            _need(not any(root.iterdir()),"stand.root_not_empty")
        else:
            root.mkdir(mode=0o700,parents=False,exist_ok=False)
        _private_dir(root)
        lock=_lock(root,create=True)
        try:
            for name in _FILES[:-1]:
                os.close(_owned_file(root/name,create=True))
            (root/"events").mkdir(mode=0o700)
            config={"format":FORMAT,"scope":scope,"source":source,"operator_id":_id(),"policy":asdict(policy),
                    "runtime_sha256":_binary_digest(binary)}
            fd=_owned_file(root/CONFIG,create=True)
            with os.fdopen(fd,"wb") as f:
                f.write(canonical_json(config)); f.flush(); os.fsync(f.fileno())
            fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
            try: os.fsync(fd)
            finally: os.close(fd)
        finally:
            os.close(lock)
        return cls.open(root,runtime_binary=binary)

    @classmethod
    def open(cls,root,*,runtime_binary=None,allow_unconfigured_horizon=False,allow_unconfigured_stream=False):
        return cls(root,runtime_binary=runtime_binary,allow_unconfigured_horizon=allow_unconfigured_horizon,allow_unconfigured_stream=allow_unconfigured_stream)

    def __init__(self,root,*,runtime_binary=None,allow_unconfigured_horizon=False,allow_unconfigured_stream=False):
        self.root=_private_dir(Path(root))
        self._lock_fd=_lock(self.root)
        self._stack=ExitStack()
        try:
            config=_read_json(self.root/CONFIG,32*1024,private=True)
            self.scope,self.source,self.operator_id,self.policy,self.runtime_sha256=_decode_config(config)
            self.format=config['format']
            self.stream_mode=config.get('runtime_stream')
            self.stream_pool=None
            _check_db_files(self.root)
            events=_private_dir(self.root/"events")
            binary=discover_runtime(runtime_binary)
            _need(binary is not None and binary.is_file() and os.access(binary,os.X_OK),"stand.rust_required")
            _need(_binary_digest(binary)==self.runtime_sha256,"stand.runtime_digest_mismatch")
            self.runtime=RustRuntime(binary,isolated_environment=self.stream_mode is not None)
            self.bundles=BundleRegistry(self.root/"bundles.db",self.runtime.gate)
            self.flow=self._stack.enter_context(RuntimeFlow(self.root/"runtime.db",events,
                self.bundles.pin,self._evaluate,policy=self.policy,stream_mode=self.stream_mode,
                allow_unconfigured_stream=allow_unconfigured_stream))
            self.flow.parser_overlay_binary=binary
            if self.stream_mode is not None:
                self.stream_pool=self._stack.enter_context(StreamPool(binary,self.runtime_sha256,
                    stream_guard.stream_policy(self.stream_mode['policy'])))
            from .runtime_delivery_horizon import policy_for
            horizon=policy_for(self.flow.db,canonical_json(self.scope),self.source)
            _need(horizon is None or self.format==HORIZON_FORMAT,'delivery.config_version_mismatch')
            _need(self.format!=HORIZON_FORMAT or horizon is not None or allow_unconfigured_horizon is True,'delivery.horizon_not_configured')
            self.store=self._stack.enter_context(SQLiteStateStore(self.root/"state.db"))
            self.session=self.store.session(self.scope,self.operator_id,roles=("owner",))
            self.reconciler=ResearchReconciler(self.session,self.flow)
            with self.session.atomic() as db:
                db.execute("CREATE TABLE IF NOT EXISTS stand_native_admissions(scope TEXT,source TEXT,bundle TEXT,proof TEXT NOT NULL,PRIMARY KEY(scope,source,bundle))")
        except BaseException as exc:
            self.close()
            if sqlite_busy(exc):raise StandError("stand.busy") from None
            raise

    def close(self):
        try:
            if getattr(self,"_stack",None) is not None:
                self._stack.close()
        finally:
            if getattr(self,"_lock_fd",None) is not None:
                os.close(self._lock_fd); self._lock_fd=None

    def __enter__(self):
        return self
    def __exit__(self,*_):
        self.close()

    def _evaluate(self,pin,raw,scope,source,observation_id):
        _need(scope==self.scope and source==self.source,"stand.scope")
        if self.stream_mode is not None:
            try:artifact=self.bundles.artifact(pin)
            except BundleError as e:
                if str(e) in {'bundle.corrupt','pin.invalid'}:
                    self.stream_pool.poison();raise StreamProtocolFault() from None
                raise FlowBusy("runtime.bundle_unavailable") from None
            except OSError:raise FlowBusy("runtime.bundle_unavailable") from None
            except Exception as e:
                if sqlite_busy(e):raise FlowBusy("runtime.bundle_busy") from None
                raise StreamProtocolFault() from None
            _need(self.stream_pool is not None,"runtime.stream_mode_required")
            def evaluate():
                if self.flow._stream_quarantined(canonical_json(scope),source):
                    raise FlowBusy("runtime.stream_quarantined")
                return _evaluate_stream(self.stream_pool,artifact,pin,raw,scope,source,observation_id,self.policy.max_event_bytes)
            # Owner shadow also calls this port directly, outside _run. Keep
            # the same F07 lock and quarantine guard during that check.
            if self.flow.db.in_transaction:return evaluate()
            with self.flow._tx():return evaluate()
        artifact=self.bundles.artifact(pin)
        result=self.runtime.evaluate(artifact,[
            {"scope":scope,"source":source,"observation_id":observation_id,"raw":raw}])[0]
        _verify_event_artifact(result,artifact)
        return result

    def active_pin(self):
        try:
            return self.bundles.pin(self.scope,self.source)
        except BundleError as e:
            if str(e)=="activation.none":
                return None
            raise

    def status(self):
        # F07 report performs a legitimate TTL sweep. No model, network, task
        # creation or bundle activation here.
        result={"format":self.format,"scope":self.scope,"source":self.source,"operator_id":self.operator_id,
                "active":self.active_pin(),"runtime_sha256":self.runtime_sha256,"capacity":asdict(self.policy),
                "runtime":self.flow.report(self.scope,self.source),
                "pending_control_events_at_most_1000":len(self.session.list_wire_outbox(limit=1000)),
                "model_calls_added_by_command":0}
        if self.stream_mode is not None:
            result["runtime_stream"]=self.flow.stream_quarantine_status(self.scope,self.source)
        from .runtime_parser_overlay import projection
        with self.flow._tx():preview=projection(self.flow.db,canonical_json(self.scope),self.source)
        if preview is not None:result["parser_preview"]=preview
        return result

    def ingest(self,upload_id,position,raw):
        _need(self.format!=HORIZON_FORMAT,'delivery.v2_required')
        _need(self.active_pin() is not None,"stand.source_not_bootstrapped")
        return self.flow.ingest(self.scope,self.source,upload_id,position,raw)

    def ingest_bytes(self, upload_id, position, raw, *, delivery_time_ms=None):
        _need((self.format==HORIZON_FORMAT)==(delivery_time_ms is not None),'delivery.v2_required')
        _need(self.active_pin() is not None,"stand.source_not_bootstrapped")
        return self.flow.ingest_bytes(self.scope,self.source,upload_id,position,raw,delivery_time_ms=delivery_time_ms)

    def observation(self,observation_id):
        result=self.flow.status(self.scope,observation_id)
        _need(result["source"]==self.source,"stand.scope")
        return result

    def recover_initial(self, *, limit=32):
        return self.flow.process_pending_initial(self.scope,self.source,limit=limit)

    def collect(self,*,limit=32):
        return self.reconciler.collect(self.source,limit=limit)

    def pending(self,*,after=0,limit=32):
        return self.reconciler.recover_pending(self.source,after=after,limit=limit)

    def feedback(self,observation_id,attempt):
        result=self.reconciler.lookup(observation_id,attempt)
        _need(result["source"]==self.source,"stand.scope")
        return result

    def read_failed_input(self,observation_id,attempt,*,authorize_material):
        _need(self.feedback(observation_id,attempt)["source"]==self.source and callable(authorize_material),"stand.scope")
        return self.reconciler.read_input(observation_id,attempt,authorize_material=authorize_material)

    def bind_parser(self,observation_id,attempt,domain,*,authorize_material):
        """Trusted owner supplies a real K03 domain bound to this retained failed input.

        No unrestricted JSON task-plan CLI; downstream typed-input binding has
        its own owner contracts and is not fabricated by this local adapter.
        """
        from .parser_research import ParserResearchDomain
        signal=self.feedback(observation_id,attempt)
        _need(signal["owner_domain"]=="parser" and type(domain) is ParserResearchDomain and domain.scope==self.scope
              and domain._source==self.source,"stand.domain_binding")
        raw=self.read_failed_input(observation_id,attempt,authorize_material=authorize_material)
        _need(raw in domain._training and domain.task_inputs and domain.goal_criteria,"stand.domain_input_mismatch")
        return self.reconciler.related_task(signal["feedback_ref"]["entity"]["id"],"parser",TaskPlan.for_domain(domain))

    def ready_parser(self,task_id,domain):
        """Separate owner approval to make the already bound Parser task READY."""
        membership=self.reconciler.task_binding(task_id)
        _need(membership["source"]==self.source,"stand.scope")
        task=self.session.get_task(task_id)
        _need(task["owner_domain"]=="parser" and task["scope"]==self.scope
              and task["input_refs"]==domain.task_inputs and task["goal_criteria"]==domain.goal_criteria,
              "stand.domain_binding")
        if task["state"]=="READY":
            return task
        _need(task["state"]=="REQUESTED","stand.task_not_requested")
        return self.session.transition_task(task_id,"READY",expected_revision=task["revision"],operation_id=_id())

    def admit_native(self,rules,examples,previous_bundle_id=None):
        """Explicit operator-provisioned baseline/fixture, NOT K01 publication."""
        _need(type(rules) is RuleSet,"stand.rules_invalid")
        if previous_bundle_id is not None:
            _native_id(previous_bundle_id)
        digest=self.bundles.freeze_examples(self.scope,self.source,examples)
        pin=self.bundles.admit(self.scope,self.source,rules,digest,previous_bundle_id=previous_bundle_id)
        _need(self.reconciler.assembly(self.source,pin["bundle_id"]) is None,"stand.research_bundle_requires_assembly_path")
        proof=canonical_json({"pin":pin,"kind":"operator_native","examples_digest":digest}).decode()
        with self.session.atomic() as db:
            key=(self.session.scope_key,self.source,pin["bundle_id"])
            prior=db.execute("SELECT proof FROM stand_native_admissions WHERE scope=? AND source=? AND bundle=?",key).fetchone()
            _need(prior is None or prior[0]==proof,"stand.native_binding_conflict")
            db.execute("INSERT INTO stand_native_admissions VALUES(?,?,?,?) ON CONFLICT(scope,source,bundle) DO NOTHING",(*key,proof))
        return pin

    def _native_pin(self,bundle_id):
        _native_id(bundle_id)
        _need(self.reconciler.assembly(self.source,bundle_id) is None,"stand.research_bundle_requires_assembly_path")
        with self.session.atomic() as db:
            row=db.execute("SELECT proof FROM stand_native_admissions WHERE scope=? AND source=? AND bundle=?",
                           (self.session.scope_key,self.source,bundle_id)).fetchone()
            _need(row is not None,"stand.native_not_admitted")
            proof=load_json(row[0]); pin=proof["pin"]
            _need(pin["scope"]==self.scope and pin["source_id"]==self.source and pin["bundle_id"]==bundle_id,
                  "stand.native_binding_conflict")
        self.bundles.artifact(pin)
        return pin

    def activate_native(self,bundle_id,expected_bundle_id,operation_id):
        self._native_pin(bundle_id)
        validate_id(operation_id)
        if expected_bundle_id is not None:
            _native_id(expected_bundle_id)
        return self.bundles.activate(self.scope,self.source,bundle_id,expected_bundle_id,operation_id)

    def rollback_native(self,bundle_id,expected_bundle_id,operation_id):
        self._native_pin(bundle_id)
        validate_id(operation_id); _native_id(expected_bundle_id)
        return self.bundles.rollback(self.scope,self.source,bundle_id,expected_bundle_id,operation_id)

    def admit_knowledge(self,registry_session,releases,examples,*,previous_pin):
        """Actual K01 published release closure and frozen Rust gate; no activation."""
        digest=self.bundles.freeze_examples(self.scope,self.source,examples)
        return self.reconciler.admit(registry_session,self.bundles,self.source,releases,
                                     suite_digest=digest,previous_pin=previous_pin)

    def activate_knowledge(self,registry_session,pin,*,expected_bundle_id,operation_id):
        _need(pin["scope"]==self.scope and pin["source_id"]==self.source,"stand.scope")
        validate_id(operation_id)
        return self.reconciler.activate(registry_session,self.bundles,pin,
                                         expected_bundle_id=expected_bundle_id,operation_id=operation_id)

    def replay(self,observation_id,failed_attempt,*,pin,operation_id,validate_complete=None):
        """K06 exact publication+assembly proof required to resolve feedback."""
        _need(pin["scope"]==self.scope and pin["source_id"]==self.source,"stand.scope")
        return self.reconciler.replay(observation_id,failed_attempt,pin=pin,operation_id=operation_id,validate_complete=validate_complete)

    def replay_native(self,observation_id,operation_id,*,expected_pin):
        """Manual F07 replay on admitted native pin. Does NOT resolve K06 feedback."""
        self.observation(observation_id)
        _need(expected_pin==self._native_pin(expected_pin["bundle_id"]),"stand.native_pin_mismatch")
        result=self.flow.replay(self.scope,observation_id,operation_id,expected_pin=expected_pin)
        return {**{k:result[k] for k in ("observation_id","attempt","outcome","pin","diagnostics","matched_parsers","availability")},
                "feedback_resolved":False,"mode":"manual_native_replay"}

    def export(self,operation_id,observation_ids=None):
        return self.flow.export(self.scope,self.source,operation_id,observation_ids)

    def confirmed_export(self,operation_id):
        return self.flow.confirmed_output(self.scope,self.source,operation_id)

    async def publish_outbox(self,js,*,limit=100,policy=None,demo_profile=False):
        _need(type(demo_profile) is bool and (isinstance(policy,DeliveryPolicy) or demo_profile),"stand.explicit_broker_policy_required")
        route=ScopedRoute(self.scope,"event",CHANNEL)
        transport=JetStreamTransport(js,route,policy or _BROKER_POLICY)
        await transport.ensure()
        report=await OutboxPublisher(transport).publish_pending(self.session,limit=limit)
        return {"channel":CHANNEL,"stream":route.stream,**asdict(report)}

    async def run_temporal_task(self,task_id,binding,*,client,wait_seconds=120):
        """Operator-supplied, exact local binding; no auto model or task creation.

        Stable task-specific queue. A timeout stops only our wait/worker; never
        cancel the durable workflow or reissue the effect. Reopen same binding.
        """
        from concurrent.futures import ThreadPoolExecutor
        from temporalio.worker import Worker
        from .temporal_workflow import ResearchWorkflow,TemporalActivities,notify_task
        _need(type(binding) is Binding and binding.workflow.session is self.session and
              type(wait_seconds) is int and 1<=wait_seconds<=3600,"stand.temporal_binding")
        membership=self.reconciler.task_binding(task_id)
        _need(membership["source"]==self.source,"stand.scope")
        task=self.session.get_task(task_id)
        _need(task["scope"]==self.scope and task.get("trigger_ref") and task["state"] in
              {"READY","RUNNING","VALIDATING","VALIDATED","SUCCEEDED","FAILED","REJECTED","CANCELLED"},
              "stand.temporal_task")
        task_ref={"kind":"task","scope":self.scope,"id":task_id}
        @contextmanager
        def bind(ref):
            _need(ref==task_ref,"stand.scope")
            yield binding
        backend=ActivityBackend(bind)
        activities=TemporalActivities(backend)
        queue="ares-stand-"+task_id
        with ThreadPoolExecutor(max_workers=2) as pool:
            async with Worker(client,task_queue=queue,workflows=[ResearchWorkflow],
                    activities=[activities.observe,activities.admit,activities.tick,activities.tick_status],
                    activity_executor=pool,max_concurrent_activities=1):
                handle=await notify_task(client,task_ref,task_queue=queue)
                try:
                    await asyncio.wait_for(handle.result(),timeout=wait_seconds)
                    timed_out=False
                except TimeoutError:
                    timed_out=True
        return {"workflow_id":workflow_id(task_ref),"task_queue":queue,"task":self.session.get_task(task_id),
                "wait_timed_out":timed_out}


async def _publish_local(stand,url,limit,policy):
    # Stand CLI only supports an explicitly configured local broker. A different
    # trusted composition can supply its authorized JetStreamContext directly.
    import nats
    u=urlsplit(url)
    _need(u.scheme=="nats" and u.hostname in {"127.0.0.1","::1","localhost","nats"} and
          u.port is not None and 1<=u.port<=65535 and not(u.query or u.fragment or u.path not in ("","/")),
          "stand.local_broker_only")
    try:
        nc=await nats.connect(servers=[url],allow_reconnect=False,connect_timeout=5,max_reconnect_attempts=0)
        try:
            return await stand.publish_outbox(nc.jetstream(),limit=limit,policy=policy)
        finally:
            await nc.close()
    except (TransportError,StandError):
        raise
    except Exception:
        raise StandError("stand.broker_unavailable") from None


def _previous(value):
    return None if value=="none" else _native_id(value)


def _output(value):
    print(canonical_json(value).decode())


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--root",required=True,type=Path)
    parser.add_argument("--runtime",type=Path)
    subs=parser.add_subparsers(dest="command",required=True)
    init=subs.add_parser("init")
    init.add_argument("--source",required=True)
    init.add_argument("--scope-json",type=Path)
    init.add_argument("--demo-policy",action="store_true",help="explicit local fixture defaults, not measured production capacity")
    init.add_argument("--ttl-seconds",type=int)
    init.add_argument("--buffer-count",type=int)
    init.add_argument("--buffer-bytes",type=int)
    init.add_argument("--overflow",choices=("backpressure","evict_oldest"))
    init.add_argument("--max-observations",type=int)
    init.add_argument("--max-attempts",type=int)
    init.add_argument("--max-outputs",type=int)
    init.add_argument("--max-batch",type=int)
    init.add_argument("--max-input-bytes",type=int)
    init.add_argument("--max-event-bytes",type=int)
    for name in ("status","collect","pending","publish-outbox"):
        p=subs.add_parser(name)
        if name!="status": p.add_argument("--limit",type=int,default=32)
        if name=="pending": p.add_argument("--after",type=int,default=0)
        if name=="publish-outbox":
            p.add_argument("--demo-policy",action="store_true")
            p.add_argument("--broker-policy",type=Path,help="explicit DeliveryPolicy JSON (all fields)")
    observe=subs.add_parser("observe",help="read-only local operational snapshot; no retention sweep")
    observe.add_argument("--format",choices=("json","prometheus"),default="json")
    p=subs.add_parser("observation"); p.add_argument("--observation-id",required=True)
    p=subs.add_parser("feedback"); p.add_argument("--observation-id",required=True); p.add_argument("--attempt",required=True,type=int)
    p=subs.add_parser("admit-native")
    p.add_argument("--rules",required=True,type=Path); p.add_argument("--examples",required=True,type=Path)
    p.add_argument("--previous-bundle-id",default="none")
    for name in ("activate-native","rollback-native"):
        p=subs.add_parser(name); p.add_argument("--bundle-id",required=True); p.add_argument("--expected-bundle-id",required=True)
        p.add_argument("--operation-id",required=True)
    p=subs.add_parser("replay-native"); p.add_argument("--observation-id",required=True)
    p.add_argument("--expected-bundle-id",required=True); p.add_argument("--operation-id",required=True)
    p=subs.add_parser("export"); p.add_argument("--operation-id",required=True); p.add_argument("--observation-id",action="append")
    p=subs.add_parser("read-export"); p.add_argument("--operation-id",required=True)
    args=parser.parse_args(argv)
    try:
        if args.command=="init":
            def chosen(name,default):
                value=getattr(args,name)
                _need(value is not None or args.demo_policy,"stand.explicit_policy_required")
                return default if value is None else value
            buf=BufferLimit(chosen("buffer_count",_DEFAULT.source.count),chosen("buffer_bytes",_DEFAULT.source.bytes))
            policy=FlowPolicy(installation=buf,tenant=buf,source=buf,ttl_seconds=chosen("ttl_seconds",_DEFAULT.ttl_seconds),
                overflow=chosen("overflow",_DEFAULT.overflow),max_batch=chosen("max_batch",_DEFAULT.max_batch),
                max_input_bytes=chosen("max_input_bytes",_DEFAULT.max_input_bytes),max_event_bytes=chosen("max_event_bytes",_DEFAULT.max_event_bytes),
                max_observations=chosen("max_observations",_DEFAULT.max_observations),
                max_attempts_per_observation=chosen("max_attempts",_DEFAULT.max_attempts_per_observation),
                max_output_operations=chosen("max_outputs",_DEFAULT.max_output_operations))
            scope=_read_json(args.scope_json,4096) if args.scope_json else None
            with RuntimeStand.create(args.root,args.source,policy=policy,scope=scope,runtime_binary=args.runtime) as stand:
                _output(stand.status())
            return 0
        if args.command=="observe":
            from .stand_observability import snapshot,prometheus,ObservationError
            try:
                observed=snapshot(args.root,runtime_binary=args.runtime)
                if args.format=="prometheus":sys.stdout.write(prometheus(observed))
                else:_output(observed)
                return 0
            except ObservationError as exc:
                _output({"error":str(exc)});return 1
        with RuntimeStand.open(args.root,runtime_binary=args.runtime) as stand:
            cmd=args.command
            if cmd=="status": result=stand.status()
            elif cmd=="collect": result={"receipts":stand.collect(limit=args.limit)}
            elif cmd=="pending": result=stand.pending(after=args.after,limit=args.limit)
            elif cmd=="observation": result=stand.observation(args.observation_id)
            elif cmd=="feedback": result=stand.feedback(args.observation_id,args.attempt)
            elif cmd=="admit-native":
                result=stand.admit_native(RuleSet.from_dict(_read_json(args.rules)),_read_json(args.examples),
                                          _previous(args.previous_bundle_id))
            elif cmd in {"activate-native","rollback-native"}:
                result=(stand.activate_native if cmd=="activate-native" else stand.rollback_native)(
                    args.bundle_id,_previous(args.expected_bundle_id),args.operation_id)
            elif cmd=="replay-native":
                pin=stand.active_pin()
                _need(pin and pin["bundle_id"]==args.expected_bundle_id,"stand.replay_pin_mismatch")
                result=stand.replay_native(args.observation_id,args.operation_id,expected_pin=pin)
            elif cmd=="publish-outbox":
                url=os.environ.get("ARES_STAND_NATS_URL")
                _need(bool(url),"stand.broker_configuration_required")
                _need(bool(args.broker_policy) != args.demo_policy,"stand.explicit_broker_policy_required")
                if args.broker_policy:
                    config=_read_json(args.broker_policy,16*1024)
                    _need(type(config) is dict and set(config)==set(asdict(_BROKER_POLICY)),"stand.broker_policy_invalid")
                    broker_policy=DeliveryPolicy(**config)
                else:
                    broker_policy=_BROKER_POLICY
                result=asyncio.run(_publish_local(stand,url,args.limit,broker_policy))
                _output(result)
                return 1 if result["failed"] else 0
            elif cmd=="export":
                result=stand.export(args.operation_id,args.observation_id)
                _output(result); return 0 if result["status"]=="confirmed" else 1
            elif cmd=="read-export":
                _,body=stand.confirmed_export(args.operation_id)
                sys.stdout.buffer.write(body); return 0
            else:
                raise StandError("stand.command")
            _output(result)
            return 0
    except (StandError,FlowError,BundleError,TransportError) as e:
        # These exceptions carry only fixed stable reason codes from trusted ports.
        code=e.code if isinstance(e,TransportError) else str(e)
        _output({"error":code})
    except Exception:
        _output({"error":"stand.failed_closed"})
    return 1


if __name__=="__main__":
    raise SystemExit(main())
