"""Private F07-only ingress attachment, never an owner or research session."""
from __future__ import annotations
import os
from pathlib import Path
import sqlite3
from .bundle_registry import BundleError, BundleRegistry
from .contracts import canonical_json,content_digest
from .f07_pilot import RustRuntime,runtime_binary as discover_runtime
from .runtime_delivery_horizon import policy_for,maintain
from .runtime_flow import RuntimeFlow,FlowBusy,sqlite_busy
from .runtime_stand import (StandError,CONFIG,HORIZON_FORMAT,_private_dir,_owned_file,
                            _read_json,_decode_config,_binary_digest,_verify_event_artifact,_lock,_need)
def _file_token(path,*,writable=False):
    fd=_owned_file(path,writable=writable)
    try:
        st=os.fstat(fd);return st.st_dev,st.st_ino
    finally:os.close(fd)
class RuntimeIngressStand:
    """Existing stand only, exact pinned identity, only F07 runtime write/read ports."""
    @classmethod
    def open(cls,root,*,runtime_binary,busy_timeout_seconds):
        return cls(root,runtime_binary=runtime_binary,busy_timeout_seconds=busy_timeout_seconds)
    def _files(self):
        # Never inspect owner state or research/K01 stores. Runtime WAL/SHM
        # are legitimate SQLite sidecars; an existing unsafe sidecar is denied.
        paths=[("runtime.db",True),("bundles.db",False)]
        root=_private_dir(self.root).lstat()
        events=_private_dir(self.root/"events").lstat()
        result=[(root.st_dev,root.st_ino),(events.st_dev,events.st_ino),_file_token(self.root/CONFIG)]
        for name,writable in paths:
            path=self.root/name;result.append(_file_token(path,writable=writable))
            for suffix in ("-wal","-shm","-journal"):
                side=self.root/(name+suffix)
                if os.path.lexists(side):
                    try:_file_token(side,writable=writable)
                    except FileNotFoundError:pass # concurrent legitimate SQLite close
        return tuple(result)
    def __init__(self,root,*,runtime_binary,busy_timeout_seconds):
        self.root=_private_dir(Path(root).absolute())
        config=_read_json(self.root/CONFIG,32*1024,private=True)
        self.scope,self.source,self.operator_id,self.policy,self.runtime_sha256=_decode_config(config)
        self.format=config["format"];self.config_digest=content_digest(config)
        self.file_tokens=self._files();events=_private_dir(self.root/"events")
        binary=discover_runtime(runtime_binary)
        _need(binary is not None and binary.is_file() and os.access(binary,os.X_OK),"stand.rust_required")
        _need(_binary_digest(binary)==self.runtime_sha256,"stand.runtime_digest_mismatch")
        self.runtime=RustRuntime(binary,isolated_environment=True);self.flow=None
        try:
            self.bundles=BundleRegistry(self.root/"bundles.db",self.runtime.gate,mode="read_export",busy_timeout_seconds=busy_timeout_seconds)
            self.flow=RuntimeFlow.open_existing(self.root/"runtime.db",events,self.bundles.pin,self._evaluate,policy=self.policy,busy_timeout_seconds=busy_timeout_seconds)
            hp=policy_for(self.flow.db,canonical_json(self.scope),self.source)
            _need((hp is not None)==(self.format==HORIZON_FORMAT),"delivery.config_version_mismatch")
            if hp is not None:
                r=hp.retirement
                _need((r.scope,r.source,r.operator_id)==(self.scope,self.source,self.operator_id),"delivery.policy_scope")
            self.horizon_policy=hp;self.stream_id=self.flow.research_stream_id
            self._assert_identity()
            self.ingress_identity=(canonical_json(self.scope),self.source,self.operator_id,self.policy,self.runtime_sha256,self.stream_id,self.config_digest,self.file_tokens)
        except BaseException as e:
            self.close()
            if sqlite_busy(e):raise StandError("stand.busy") from None
            raise
    def _assert_identity(self):
        _need(content_digest(_read_json(self.root/CONFIG,32*1024,private=True))==self.config_digest and self._files()==self.file_tokens and self.flow.research_stream_id==self.stream_id and policy_for(self.flow.db,canonical_json(self.scope),self.source)==self.horizon_policy,"ingress.stand_identity_changed")
    def close(self):
        if self.flow is not None:self.flow.close();self.flow=None
    def __enter__(self):return self
    def __exit__(self,*_):self.close()
    def active_pin(self):
        try:return self.bundles.pin(self.scope,self.source)
        except BundleError as e:
            if str(e)=="activation.none":return None
            raise
        except sqlite3.OperationalError as e:
            if sqlite_busy(e):raise StandError("stand.busy") from None
            raise
    def _evaluate(self,pin,raw,scope,source,observation_id):
        _need(scope==self.scope and source==self.source,"stand.scope")
        try:artifact=self.bundles.artifact(pin)
        except BundleError:raise FlowBusy("runtime.bundle_unavailable") from None
        except sqlite3.OperationalError as e:
            if sqlite_busy(e):raise FlowBusy("runtime.bundle_busy") from None
            raise FlowBusy("runtime.bundle_unavailable") from None
        result=self.runtime.evaluate(artifact,[{"scope":scope,"source":source,"observation_id":observation_id,"raw":raw}])[0]
        _verify_event_artifact(result,artifact)
        return result
    def ingest_bytes(self,upload_id,position,raw,*,delivery_time_ms=None):
        self._assert_identity()
        _need((self.format==HORIZON_FORMAT)==(delivery_time_ms is not None),"delivery.v2_required")
        _need(self.active_pin() is not None,"stand.source_not_bootstrapped")
        return self.flow.ingest_bytes(self.scope,self.source,upload_id,position,raw,delivery_time_ms=delivery_time_ms)
    def maintain_horizon(self,policy,*,limit):
        """V2 retirement must still exclude owner projection/config changes."""
        _need(self.format==HORIZON_FORMAT,"delivery.v2_required")
        # A known existing projection journal is a refusal even during an
        # owner operation. Recheck under lock before any retirement writes.
        if any(os.path.lexists(self.root/("projections.db"+suffix)) for suffix in ("","-wal","-shm","-journal")):
            return {"blocked_reason":"retirement.projection_journal_present"}
        try:fd=_lock(self.root)
        except StandError as e:
            if str(e)=="stand.busy":return {"maintenance_deferred_owner_busy":True,"blocked_reason":None}
            raise
        try:
            self._assert_identity()
            if any(os.path.lexists(self.root/("projections.db"+suffix)) for suffix in ("","-wal","-shm","-journal")):
                return {"blocked_reason":"retirement.projection_journal_present"}
            return maintain(self.flow,policy,limit=limit)
        finally:os.close(fd)
