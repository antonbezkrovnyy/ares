"""Reconstruct explicit private owner plans for the real local K18 host.

The caller supplies an already configured, scoped ResearchCoordinator (currently
local script only). This port does not provision routes, choose an owner, invent
input examples, publish automatically, or discover a provider. Every effect
uses an exact owner-approved document and the existing K18/K06/F02 gates.
"""
from contextlib import contextmanager
from copy import deepcopy
import os
from uuid import uuid4

from .contracts import content_digest, load_json, validate_id
from .coordinated_research import DOMAINS, ResearchCoordinator
from .domains.pipeline import parse, normalize
from .domains.rules import ref
from .downstream_research import DownstreamResearchDomain
from .neighbor_requirements import capabilities
from .runtime_stand import _private_dir, _owned_file
from .stand_research import StandResearch, _document, _json, _sha, _read_private

FORMAT = "ares.local.k18.owner-plan/1.0.0"
_KEYS = frozenset("format scope source operator_id stand_case_id coordination_case_id owner rule_id version upstream_ref catalog_refs training frozen required_capabilities upstream_expected".split())


class StandK18Error(ValueError):
    """Stable refusal; never forwards protected material or provider text."""


def _need(ok, code):
    if not ok:
        raise StandK18Error("stand_k18." + code)


class _View:
    def __init__(self, parser, normalizer=None):
        self.parser, self.normalizer = parser, normalizer

    def to_dict(self):
        return {"parsers": [self.parser], "normalizers": [self.normalizer] if self.normalizer else [], "taxonomies": []}


class StandK18Plans:
    """Private, owner-locked reconstruction, not a new scheduler or CLI runtime."""
    def __init__(self, svc, coordinator):
        _need(type(svc) is StandResearch and type(coordinator) is ResearchCoordinator and
              coordinator.session is svc.stand.session and coordinator.reconciler is svc.stand.reconciler and
              coordinator.reader._registry is svc.registry and coordinator.scope == svc.scope and
              svc.stand._lock_fd is not None, "binding")
        self.svc, self.co, self.stand = svc, coordinator, svc.stand
        self.key = svc.key
        self.root = svc.root / "k18-plans"
        self.root.mkdir(mode=0o700, exist_ok=True)
        _private_dir(self.root)
        with self.stand.session.atomic() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS stand_k18_bindings(
              scope TEXT NOT NULL, case_id TEXT NOT NULL, stand_case_id TEXT NOT NULL,
              body TEXT NOT NULL, digest TEXT NOT NULL, PRIMARY KEY(scope,case_id),
              UNIQUE(scope,stand_case_id))""")
            db.execute("""CREATE TABLE IF NOT EXISTS stand_k18_owner_plans(
              scope TEXT NOT NULL, case_id TEXT NOT NULL, owner TEXT NOT NULL,
              sha256 TEXT NOT NULL, PRIMARY KEY(scope,case_id,owner))""")

    def _authorize(self, action, cid):
        self.stand.session.require_role("owner")
        self.stand.session.authorize("coordination." + action,
            subject={"kind": "runtime_feedback", "id": validate_id(cid), "scope": self.svc.scope})

    def _co_case(self, cid):
        with self.co.journal.tx() as db:
            c = self.co._case(db, validate_id(cid))
        self.co._case_read_allowed(c)
        return c

    def _binding(self, cid):
        with self.stand.session.atomic() as db:
            row = db.execute("SELECT body,digest FROM stand_k18_bindings WHERE scope=? AND case_id=?",
                             (self.key, validate_id(cid))).fetchone()
        _need(row is not None, "parser_plan_required")
        b = load_json(row[0])
        _need(_json(b) == row[0] and content_digest(b) == row[1], "binding_corrupt")
        c = self.svc._case(b["stand_case_id"])
        k = self._co_case(cid)
        _need(b["case_digest"] == content_digest(k) and b["scope"] == self.svc.scope and
              b["source"] == self.stand.source and b["operator_id"] == self.stand.operator_id and
              c.get("k18_case_id") == cid and c["run"] is None and c["model_material"] is True and
              b["plan_sha256"] == c["plan_sha256"] and b["suite_sha256"] == c["suite_sha256"] and
              b["suite_digest"] == c["suite_digest"] and b["previous_pin"] == c["previous_pin"] and
              b["task_id"] == c["task_id"] and k["feedback_ref"] == c["feedback"]["feedback_ref"],
              "binding_changed")
        _need(self.svc._synthetic_origin(c) == b["origin_digest"], "origin_changed")
        return b, c

    def bind_parser(self, cid, stand_case_id, *, plan_sha256, suite_sha256, authorize):
        """Reserve the existing exact REQUESTED task to K18 before any effect."""
        _need(authorize is True, "approval_required")
        c = self.svc._case(stand_case_id)
        self._authorize("stage", stand_case_id)
        k = self._co_case(cid)
        _need(k["feedback_ref"] == c["feedback"]["feedback_ref"] and k["source"] == self.stand.source and
              k["synthetic_authorized"] is True and c["plan_sha256"] == plan_sha256 and
              c["suite_sha256"] == suite_sha256 and c["model_material"] is True and c["run"] is None,
              "approval_mismatch")
        self.co._authorized_case(k)
        origin = self.svc._synthetic_origin(c)
        b = {"scope": self.svc.scope, "source": self.stand.source, "operator_id": self.stand.operator_id,
             "case_id": cid, "stand_case_id": stand_case_id, "case_digest": content_digest(k),
             "plan_sha256": plan_sha256, "suite_sha256": suite_sha256, "suite_digest": c["suite_digest"],
             "previous_pin": c["previous_pin"], "task_id": c["task_id"], "origin_digest": origin}
        with self.stand.session.atomic() as db:
            row = db.execute("SELECT body,digest FROM stand_k18_bindings WHERE scope=? AND case_id=?",
                             (self.key, cid)).fetchone()
            if row:
                _need(row[0] == _json(b) and row[1] == content_digest(b) and c.get("k18_case_id") == cid,
                      "binding_conflict")
            else:
                _need(not c.get("k18_case_id"), "case_reserved")
                # Do not mix even an expired queued one-shot authorization with
                # this different three-owner budget/route/session.
                worker = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='stand_worker_jobs'").fetchone()
                _need(not worker or not db.execute("SELECT 1 FROM stand_worker_jobs WHERE scope=? AND source=? AND operator_id=? AND case_id=?",
                    (self.key, self.stand.source, self.stand.operator_id, stand_case_id)).fetchone(), "case_reserved")
                t = self.stand.session.get_task(c["task_id"])
                _need(t["state"] == "REQUESTED" and t["current_epoch"] == 0 and
                      not self.svc._ledger(c["task_id"]) and not self.stand.session.list_pending_effects(c["task_id"]),
                      "prior_effect")
                _need(self.stand.active_pin() == c["previous_pin"] and
                      self.stand.observation(c["feedback"]["observation_id"])["availability"] == "retained",
                      "observation_not_pending")
                c["k18_case_id"] = cid
                db.execute("INSERT INTO stand_k18_bindings VALUES(?,?,?,?,?)",
                           (self.key, cid, stand_case_id, _json(b), content_digest(b)))
                db.execute("UPDATE stand_research_cases SET body=? WHERE scope=? AND case_id=?",
                           (_json(c), self.key, stand_case_id))
        return self.prepare_stage(cid, "parser")

    def _file(self, cid, owner):
        _need(owner in DOMAINS[1:], "owner")
        return self.root / (validate_id(cid) + "." + owner + ".json")

    def _file_digest(self, cid, owner):
        with self.stand.session.atomic() as db:
            row = db.execute("SELECT sha256 FROM stand_k18_owner_plans WHERE scope=? AND case_id=? AND owner=?",
                             (self.key, cid, owner)).fetchone()
        return row[0] if row else None

    def _write_doc(self, path, body):
        if path.exists() or path.is_symlink():
            _need(_read_private(path) == body, "plan_conflict")
            return
        tmp = self.root / (".plan-" + str(uuid4()) + ".tmp")
        try:
            with os.fdopen(_owned_file(tmp, create=True), "wb") as f:
                f.write(body); f.flush(); os.fsync(f.fileno())
            os.rename(tmp, path)
            fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
            try: os.fsync(fd)
            finally: os.close(fd)
        finally:
            if tmp.exists(): tmp.unlink()

    def _checked_doc(self, cid, b, doc):
        _need(type(doc) is dict and set(doc) == _KEYS and doc["format"] == FORMAT and
              doc["scope"] == b["scope"] and doc["source"] == b["source"] and
              doc["operator_id"] == b["operator_id"] and doc["stand_case_id"] == b["stand_case_id"] and
              doc["coordination_case_id"] == cid and doc["owner"] in DOMAINS[1:], "plan_binding")
        n = doc["owner"]
        status = self.co.status(cid)
        prev = status["stages"][DOMAINS[DOMAINS.index(n)-1]]
        _need(prev["phase"] == "release_accepted" and prev["release_ref"] == doc["upstream_ref"],
              "upstream_not_accepted")
        caps = capabilities(n, doc["required_capabilities"])
        _need(bool(caps), "criterion_required")
        ex = doc["upstream_expected"]
        field = "captures" if n == "normalization" else "values"
        _need(type(ex) is dict and set(ex) == {"outcome", field} and
              ex["outcome"] == ("unique_match" if n == "normalization" else "normalized") and
              type(ex[field]) is dict and bool(ex[field]), "criterion_shape")
        if n == "taxonomy":
            _need(all(type(v) is dict and set(v) == {"type", "unit", "value"} for v in ex[field].values()),
                  "criterion_shape")
        return doc

    def _recheck(self, c, doc, rec):
        """Execute exact newly published upstream before closing owner's criterion."""
        _need(rec["ref"] == doc["upstream_ref"], "upstream_mismatch")
        n = doc["owner"]
        p = rec if n == "normalization" else self.svc.reader.read(
            self.co.status(c["k18_case_id"])["stages"]["parser"]["release_ref"])
        parser = p["content"]
        # Initial reconstruction slice is legacy native owner ports. Graph and
        # chain require their own component/profile graph material and controls.
        _need(parser["format"] == "ares.parser/1.0.0" and
              (n == "normalization" or rec["content"]["format"] == "ares.normalization/1.0.0"),
              "unsupported_upstream")
        if n == "taxonomy":
            _need(p["ref"] in rec["dependencies"], "upstream_mismatch")
        f = c["feedback"]
        raw = self.stand.read_failed_input(f["observation_id"], f["attempt"],
            authorize_material=lambda actual: actual["feedback_ref"] == f["feedback_ref"])
        _need(_sha(raw.encode("utf-8")) == self.svc._load_plan(c).input_sha256, "retained_input_changed")
        view = _View(parser, rec["content"] if n == "taxonomy" else None)
        actual = parse(view, raw, self.stand.source)
        if actual["outcome"] != "unique_match" or actual["parser"] != ref(parser): return False
        if n == "normalization":
            projected = {"outcome": actual["outcome"], "captures": actual["captures"]}
        else:
            actual = normalize(view, actual)
            if actual["outcome"] != "normalized" or actual["normalization"] != ref(rec["content"]): return False
            projected = {"outcome": actual["outcome"], "values": {
                k: {f: v[f] for f in ("type", "unit", "value")} for k, v in actual["values"].items()}}
        return projected == doc["upstream_expected"]

    @contextmanager
    def _downstream(self, cid, doc):
        n = doc["owner"]
        d = DownstreamResearchDomain(self.svc._actor(n, "researcher"), owner=n,
            rule_id=doc["rule_id"], version=doc["version"], upstream_ref=doc["upstream_ref"],
            catalog_refs=doc["catalog_refs"], training=doc["training"], frozen=doc["frozen"],
            state_path=self.root / (validate_id(cid) + "." + n + ".db"), allow_model_material=True)
        try:
            yield d
        finally:
            d.close()

    def approve_downstream(self, cid, body, sha256, *, authorize):
        _need(authorize is True, "approval_required")
        b, c = self._binding(cid)
        self._authorize("stage", b["stand_case_id"])
        doc = self._checked_doc(cid, b, _document(body, sha256))
        n = doc["owner"]
        old = self._file_digest(cid, n)
        _need(old is None or old == sha256, "plan_conflict")
        if old is None:
            # Reject invalid owner controls/criterion before storing immutable
            # approval. Constructor stores owner evidence only; no task/effect.
            _need(self._recheck(c, doc, self.svc.reader.read(doc["upstream_ref"])), "criterion_failed")
            with self._downstream(cid, doc):
                self._write_doc(self._file(cid, n), body)
                with self.stand.session.atomic() as db:
                    db.execute("INSERT INTO stand_k18_owner_plans VALUES(?,?,?,?)", (self.key, cid, n, sha256))
        return self.prepare_stage(cid, n)

    def _doc(self, cid, b, n):
        sha = self._file_digest(cid, n)
        _need(sha is not None, "owner_plan_required")
        return self._checked_doc(cid, b, _document(_read_private(self._file(cid, n)), sha))

    @contextmanager
    def domain(self, cid, name):
        b, c = self._binding(cid)
        _need(name in DOMAINS, "owner")
        if name == "parser":
            with self.svc._domain(c) as d:
                yield d
        else:
            doc = self._doc(cid, b, name)
            with self._downstream(cid, doc) as d:
                # Exact stored approved owner evidence, not proof generated by
                # model. Reopening does not expand authorization.
                self.svc._trust(d.controls_ref, "owner_controls")
                yield d

    def prepare_stage(self, cid, name):
        b, c = self._binding(cid)
        self._authorize("stage", b["stand_case_id"])
        with self.domain(cid, name) as d:
            owner = self.svc._actor(name, "owner")
            if name == "parser":
                return self.co.prepare_stage(cid, name, owner, d)
            doc = self._doc(cid, b, name)
            return self.co.prepare_stage(cid, name, owner, d,
                required_capabilities=doc["required_capabilities"], criterion_ref=d.task_inputs[-1],
                parent_recheck=lambda parent, criterion, rec: self._recheck(c, doc, rec))

    def tick(self, cid, name):
        """One bounded K18 activity; ambiguous claims remain unresolved."""
        with self.domain(cid, name) as d:
            return self.co.step(cid, name, d)

    def publish_terminal(self, cid, name, *, candidate_ref, evidence_refs, authorize):
        """Explicit independent owner publication. Acceptance is still separate."""
        _need(authorize is True and name in DOMAINS, "approval_required")
        b, c = self._binding(cid)
        self._authorize("publish", b["stand_case_id"])
        status = self.co.status(cid)
        s = status["stages"][name]
        _need(s["phase"] in ("awaiting_owner_release", "release_accepted") and
              not status["accounting"]["reconciliation_required"] and not status["accounting"]["budget_exceeded"],
              "terminal_required")
        tid = s["task_id"]
        task = self.stand.session.get_task(tid)
        _need(task["state"] == "SUCCEEDED" and task["result_refs"] == [candidate_ref] and
              bool(evidence_refs) and task["evidence_refs"] == evidence_refs and not self.stand.session.list_pending_effects(tid),
              "terminal_mismatch")
        with self.domain(cid, name) as d:
            # No new publication based on a stale/deauthorized K18 route,
            # changed owner plan, unmet requester requirement or claimed tick.
            with self.co.journal.tx() as db:
                k = self.co._case(db, cid)
                row, stage = self.co._stage(db, cid, name)
                _need(row["task_id"] == tid and self.co._owner_plan(d, name) == stage["plan"],
                      "task_binding")
                self.co._authorized_case(k)
                self.co._authorized_stage(k, stage)
                self.co._task_matches(k, stage, task)
                self.co._verified_requirement(db, k, stage)
                _need(not self.co._claimed(tid), "uncertain_activity")
            if name == "parser":
                _need(c["task_id"] == tid, "task_binding")
                r = self.svc._publish_parser_terminal(c)["parser_release"]
            else:
                r = self.stand.reconciler.publish_terminal(tid, self.svc._actor(name, "researcher"),
                                                          self.svc._actor(name, "publisher"))
        return {"release_ref": r, "candidate_ref": deepcopy(candidate_ref), "activation_authority": False}

    def accept_release(self, cid, name, release_ref):
        with self.domain(cid, name) as d:
            return self.co.accept_release(cid, name, self.svc._actor(name, "owner"), release_ref, d)

    def assemble(self, cid, releases, *, authorize):
        """Explicit F07 admission, still no activation or replay."""
        _need(authorize is True, "approval_required")
        b, c = self._binding(cid)
        self._authorize("assemble", b["stand_case_id"])
        status = self.co.status(cid)
        _need(status["status"] == "owner_releases_bound" and not status["accounting"]["reconciliation_required"] and
              all(status["stages"][n]["release_ref"] in releases for n in DOMAINS), "unaccepted_release")
        return self.svc._assemble(c, releases)
