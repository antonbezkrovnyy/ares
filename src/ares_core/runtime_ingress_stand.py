"""Private F07-only ingress attachment, never an owner or research session."""
from __future__ import annotations
import os
from pathlib import Path
import sqlite3
from .bundle_registry import BundleError, BundleRegistry
from .contracts import canonical_json,content_digest
from .f07_pilot import RustRuntime,runtime_binary as discover_runtime
from .runtime_delivery_horizon import policy_for,maintain
from .runtime_flow import RuntimeFlow,FlowBusy,StreamProtocolFault,sqlite_busy
from .runtime_stream import StreamPool
from . import runtime_stream_guard as stream_guard
from .runtime_stand import (StandError,CONFIG,HORIZON_FORMAT,_private_dir,_owned_file,
                            _read_json,_decode_config,_binary_digest,_verify_event_artifact,_evaluate_stream,_lock,_need)
from .sqlite_file_identity import private_sqlite_stat
def _file_token(path,*,writable=False):
    st=private_sqlite_stat(path,writable=writable);return st.st_dev,st.st_ino
class RuntimeIngressStand:
    """Existing stand only, exact pinned identity, only F07 runtime write/read ports."""
    @classmethod
    def open(cls,root,*,runtime_binary,busy_timeout_seconds,stream_pool=None):
        return cls(root,runtime_binary=runtime_binary,busy_timeout_seconds=busy_timeout_seconds,stream_pool=stream_pool)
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
    def __init__(self,root,*,runtime_binary,busy_timeout_seconds,stream_pool=None):
        self.root=_private_dir(Path(root).absolute())
        config=_read_json(self.root/CONFIG,32*1024,private=True)
        self.scope,self.source,self.operator_id,self.policy,self.runtime_sha256=_decode_config(config)
        self.format=config["format"];self.config_digest=content_digest(config)
        self.stream_mode=config.get('runtime_stream');self.stream_pool=None;self._owns_stream_pool=False
        self.file_tokens=self._files();events=_private_dir(self.root/"events")
        binary=discover_runtime(runtime_binary)
        _need(binary is not None and binary.is_file() and os.access(binary,os.X_OK),"stand.rust_required")
        _need(_binary_digest(binary)==self.runtime_sha256,"stand.runtime_digest_mismatch")
        self.runtime=RustRuntime(binary,isolated_environment=True);self.flow=None
        try:
            self.bundles=BundleRegistry(self.root/"bundles.db",self.runtime.gate,mode="read_export",busy_timeout_seconds=busy_timeout_seconds)
            self.flow=RuntimeFlow.open_existing(self.root/"runtime.db",events,self.bundles.pin,self._evaluate,
                policy=self.policy,busy_timeout_seconds=busy_timeout_seconds,stream_mode=self.stream_mode)
            self.flow.parser_overlay_binary=binary
            if self.stream_mode is None:
                _need(stream_pool is None,"runtime.stream_mode_required")
            else:
                policy=stream_guard.stream_policy(self.stream_mode['policy'])
                if stream_pool is None:
                    self.stream_pool=StreamPool(binary,self.runtime_sha256,policy);self._owns_stream_pool=True
                else:
                    _need(isinstance(stream_pool,StreamPool) and stream_pool.binary==binary.resolve()
                          and stream_pool.binary_sha256==self.runtime_sha256 and stream_pool.policy==policy,
                          "runtime.stream_mode_mismatch")
                    self.stream_pool=stream_pool
            hp=policy_for(self.flow.db,canonical_json(self.scope),self.source)
            _need((hp is not None)==(self.format==HORIZON_FORMAT),"delivery.config_version_mismatch")
            if hp is not None:
                r=hp.retirement
                _need((r.scope,r.source,r.operator_id)==(self.scope,self.source,self.operator_id),"delivery.policy_scope")
            self.horizon_policy=hp;self.stream_id=self.flow.research_stream_id
            self._assert_identity()
            if os.path.lexists(self.root/'postgres-control.json'):
                from .runtime_pg_overlay_cache import sync
                sync(self)
                from .runtime_pg_chain_cache import sync as sync_chain
                sync_chain(self)
            self.ingress_identity=(canonical_json(self.scope),self.source,self.operator_id,self.policy,self.runtime_sha256,self.stream_id,self.config_digest,self.file_tokens)
        except BaseException as e:
            self.close()
            if sqlite_busy(e):raise StandError("stand.busy") from None
            raise
    def _assert_identity(self):
        _need(content_digest(_read_json(self.root/CONFIG,32*1024,private=True))==self.config_digest and self._files()==self.file_tokens and self.flow.research_stream_id==self.stream_id and policy_for(self.flow.db,canonical_json(self.scope),self.source)==self.horizon_policy,"ingress.stand_identity_changed")
    def detach_stream_pool(self):
        # Transfer only the explicitly configured pool to the synchronous
        # ingress daemon (same owner thread). No new authority is created.
        _need(self.stream_pool is None or self._owns_stream_pool,"runtime.stream_mode_mismatch")
        self._owns_stream_pool=False
        return self.stream_pool
    def close(self):
        try:
            if self._owns_stream_pool and self.stream_pool is not None:self.stream_pool.close()
        finally:
            self._owns_stream_pool=False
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
        except BundleError as e:
            if self.stream_mode is not None and str(e) in {'bundle.corrupt','pin.invalid'}:
                self.stream_pool.poison();raise StreamProtocolFault() from None
            raise FlowBusy("runtime.bundle_unavailable") from None
        except sqlite3.OperationalError as e:
            if sqlite_busy(e):raise FlowBusy("runtime.bundle_busy") from None
            raise FlowBusy("runtime.bundle_unavailable") from None
        if self.stream_mode is not None:
            _need(self.stream_pool is not None,"runtime.stream_mode_required")
            return _evaluate_stream(self.stream_pool,artifact,pin,raw,scope,source,observation_id,self.policy.max_event_bytes)
        result=self.runtime.evaluate(artifact,[{"scope":scope,"source":source,"observation_id":observation_id,"raw":raw}])[0]
        _verify_event_artifact(result,artifact)
        return result
    def ingest_bytes(self,upload_id,position,raw,*,delivery_time_ms=None,live_context=None):
        self._assert_identity()
        _need((self.format==HORIZON_FORMAT)==(delivery_time_ms is not None),"delivery.v2_required")
        _need(self.active_pin() is not None,"stand.source_not_bootstrapped")
        return self.flow.ingest_bytes(self.scope,self.source,upload_id,position,raw,delivery_time_ms=delivery_time_ms,live_context=live_context)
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
            result=maintain(self.flow,policy,limit=limit)
            if os.path.lexists(self.root/'postgres-control.json') and result.get('blocked_reason') not in ('delivery.clock_regression','delivery.clock_step','retirement.projection_journal_present'):
                # Existing TTL is enforced even with no grant file or when
                # tombstones are full. Only this F07 owner writes local RAW.
                self.flow.expire()
            if not result.get('blocked_reason') and os.path.lexists(self.root/'postgres-control.json'):
                from .runtime_pg_expired_retirement import apply_grants
                try:result['retired_pg_unknown_this_batch']=apply_grants(self,policy.retirement,limit=limit)
                except (StandError,ValueError,TypeError,KeyError,AttributeError):
                    result['retired_pg_unknown_this_batch']=0
                    result['pg_retirement_grant_unavailable']=True
            return result
        finally:os.close(fd)
