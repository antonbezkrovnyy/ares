"""Explicit synthetic, injected-only provider adapter. No network implementation."""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from copy import deepcopy
from .contracts import digest_bytes, load_json, validate_id

from .llm_provider import ProviderConfig, MAX_WIRE
from .provider_egress_gate import ProviderEgressGate, EgressError, need, is_digest
from .research_gateway import OpenAIResearchProvider
from .research_material import ResearchMaterial
from .transport_provenance import TransportUnknown, provenance

# Representation bound for explicitly fake credentials, not provider key policy.
MAX_FAKE_KEY = 256


class LocalFixtureProvider(OpenAIResearchProvider):
    """Reuse actual K05 payload/result contract; only a trusted local mock is callable.

    No registration, CLI, default transport, external network or environment-key path.
    Owner must explicitly approve this fixture composition. Caller must use the
    gate before reserving; the final durable record independently enforces it.
    """
    def __init__(self, gate, material, *, policy_digest, secret_directory,
                 secret_version, mock_exchange, authorize_fixture, timeout_seconds):
        need(authorize_fixture is True and type(gate) is ProviderEgressGate
             and type(material) is ResearchMaterial and material.scope==gate.scope
             and callable(mock_exchange) and is_digest(policy_digest),'fixture_approval')
        self.gate=gate
        self.policy_digest=policy_digest
        self.secret_version=validate_id(secret_version)
        self.secret_directory=Path(secret_directory)
        self.exchange=mock_exchange
        p=self._pinned()
        config=ProviderConfig(p['endpoint'],p['model'],'ARES_UNUSED_FIXTURE_KEY',
            p['route_kind'],p['payer'],p['max_cost']['currency'],p['input_rate'],
            p['output_rate'],timeout_seconds=timeout_seconds)
        super().__init__(config,material,allowed_endpoints=(p['endpoint'],),clock=material.clock)
        self.account_id=p['account_id']

    def _pinned(self):
        with self.gate.session.atomic() as db:
            p,_,d,_,_=self.gate._current(db)
            need(d==self.policy_digest and p['secret_version']==self.secret_version,'fixture_policy_pin')
            return deepcopy(p)

    def _credential(self):
        # Open the private directory first; resolve the UUID filename relative to
        # its descriptor. No ambient env fallback, model-supplied path, or key hash.
        directory=None;fd=None
        try:
            directory=os.open(self.secret_directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            ds=os.fstat(directory)
            need(ds.st_uid==os.getuid() and stat.S_IMODE(ds.st_mode)==0o700,'fixture_secret_directory')
            fd=os.open(self.secret_version+'.key',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
            before=os.fstat(fd)
            need(stat.S_ISREG(before.st_mode) and before.st_uid==os.getuid() and before.st_nlink==1
                 and stat.S_IMODE(before.st_mode)==0o600 and 0<before.st_size<=MAX_FAKE_KEY,'fixture_secret_file')
            with os.fdopen(fd,'rb') as f:
                fd=None
                data=f.read(MAX_FAKE_KEY+1)
                after=os.fstat(f.fileno())
            need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)
                 ==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
                 and len(data)==before.st_size,'fixture_secret_changed')
            need(re.fullmatch(rb'fixture-only-[A-Za-z0-9._-]+\n?',data) is not None,'fixture_fake_key_required')
            return data.rstrip(b'\n').decode('ascii')
        except EgressError:raise
        except (OSError,ValueError,TypeError):raise EgressError('egress.fixture_secret_unavailable') from None
        finally:
            if fd is not None:os.close(fd)
            if directory is not None:os.close(directory)

    def _preflight(self,request):
        self._pinned()
        return super()._preflight(request)

    def before_intent(self,request):
        # Real K05 context and fake credential feasibility, then advisory gate.
        try:self._preflight(request)
        except Exception:raise EgressError('egress.fixture_preflight_denied') from None
        return self.gate.before_intent(request)

    def _check_current_payload(self,request,payload,key):
        super()._check_current_payload(request,payload,key)
        digest=digest_bytes(payload)
        receipt=self.gate.record_handoff(request,digest)
        # Re-read actual K05 context+grant and key once after the receipt.
        # Revocation before final authorization prevents the mock but does not
        # discard the conservative possible-handoff receipt.
        super()._check_current_payload(request,payload,key)
        self.gate.confirm_handoff(request,digest,receipt['receipt_digest'])
        return receipt

    def _send(self,payload,key,timeout,*,before_send=None):
        # Overrides the entire HTTPS implementation. No sockets/DNS/proxies/
        # redirects/retry logic are available at this adapter boundary.
        try:
            need(callable(before_send),'fixture_handoff_callback')
            receipt=before_send()
            need(receipt.get('possible_handoff') is True,'fixture_handoff_callback')
        except Exception:
            raise TransportUnknown(provenance('before_post','local_guard_refused')) from None
        try:
            status,body=self.exchange(endpoint=self.config.endpoint,account_id=self.account_id,
                model=self.config.model,payload=payload,key=key,timeout_seconds=timeout)
        except Exception:
            raise TransportUnknown(provenance('post','transport_error')) from None
        if type(status) is not int:
            raise TransportUnknown(provenance('response_decode','response_invalid'))
        if status!=200:
            raise TransportUnknown(provenance('response_headers','http_status_non200',status=status))
        if type(body) is not bytes:
            raise TransportUnknown(provenance('response_decode','response_invalid'))
        if len(body)>MAX_WIRE:
            raise TransportUnknown(provenance('response_body','response_too_large'))
        try:return load_json(body)
        except Exception:raise TransportUnknown(provenance('response_decode','response_invalid')) from None
