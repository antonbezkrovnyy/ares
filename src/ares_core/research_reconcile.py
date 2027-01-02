"""K06 local feedback -> scoped F02 work -> owner releases -> F07 admission.

Trusted host composition, not an ingress/worker service. No model client here.
SQLite F02 and RuntimeFlow may restart independently: the runtime's append-only
completion cursor and the consumer receipt + local F02 task are the handoff.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from typing import Callable
from uuid import uuid4
import sqlite3

from .contracts import canonical_json, content_digest, load_json, validate_contract, validate_id
from .domains.rules import RuleSet, ref, token
from .temporal_adapter import workflow_id
from . import runtime_live_origin as live_origin


class ReconcileError(ValueError):
    """Stable control-plane errors without samples, private evidence or provider messages."""


def _check(value, code):
    if not value:
        raise ReconcileError(code)


def _json(value):
    return canonical_json(value).decode("utf-8")


def _id():
    return str(uuid4())


def _version(scope, kind, uid, digest):
    return validate_contract("VersionRef", {"entity": {"kind": kind, "id": uid, "scope": scope},
                                            "revision": 1, "content_digest": digest})


def _task_ref(scope, tid):
    return {"kind": "task", "id": validate_id(tid), "scope": scope}


_DOMAINS = {"parser": "parsers", "normalization": "normalizers", "taxonomy": "taxonomies"}
_ROUTE = {"unknown_format": "parser", "ambiguous_parser": "parser", "parser_error": "parser",
          "normalization_error": "normalization", "taxonomy_error": "taxonomy"}

_OCCURRENCE_MODE='per_occurrence_v1'
_OCCURRENCE_FORMAT='ares.k06.live-occurrence-mode/1'
_MODE_FIELDS={'format','scope','stream_id','source','operator_id','origin_policy_digest','generation_id','collector_config_sha256','classification','identity_mode'}
# Current live stand F02 is SQLite. The prior PostgreSQL dialect/migrations
# remain unchanged and explicitly refuse this opt-in until its own fence exists.
_MODE_SCHEMA=(
    """CREATE TABLE IF NOT EXISTS k06_source_mode(scope TEXT NOT NULL,stream TEXT NOT NULL,source TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(scope,stream,source))""",
    """CREATE TRIGGER IF NOT EXISTS k06_occurrence_mode_fence BEFORE INSERT ON k06_feedback WHEN EXISTS(
      SELECT 1 FROM k06_source_mode m WHERE m.scope=NEW.scope AND m.stream=json_extract(NEW.origin,'$.stream_id') AND m.source=json_extract(NEW.origin,'$.source')
       AND (json_extract(NEW.origin,'$.identity_mode') IS NOT 'per_occurrence_v1' OR json_extract(NEW.origin,'$.mode_digest') IS NOT m.digest))
      BEGIN SELECT RAISE(ABORT,'feedback.occurrence_mode_required'); END""",
    """CREATE TRIGGER IF NOT EXISTS k06_occurrence_mode_no_update BEFORE UPDATE ON k06_source_mode BEGIN SELECT RAISE(ABORT,'feedback.occurrence_mode_immutable'); END""",
    """CREATE TRIGGER IF NOT EXISTS k06_occurrence_mode_no_delete BEFORE DELETE ON k06_source_mode BEGIN SELECT RAISE(ABORT,'feedback.occurrence_mode_immutable'); END""",)
_MODE_TRIGGERS={'k06_occurrence_mode_fence','k06_occurrence_mode_no_update','k06_occurrence_mode_no_delete'}

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS k06_cursors(scope TEXT, stream TEXT, source TEXT, seq INTEGER NOT NULL,
            PRIMARY KEY(scope,stream,source))""",
    """CREATE TABLE IF NOT EXISTS k06_feedback(scope TEXT, id TEXT, fingerprint TEXT NOT NULL, origin TEXT NOT NULL,
            PRIMARY KEY(scope,id), UNIQUE(scope,fingerprint))""",
    """CREATE TABLE IF NOT EXISTS k06_occurrences(scope TEXT, stream TEXT, observation TEXT, revision INTEGER,
            feedback TEXT NOT NULL, resolution TEXT, PRIMARY KEY(scope,stream,observation,revision))""",
    """CREATE TABLE IF NOT EXISTS k06_work(scope TEXT, feedback TEXT, domain TEXT, task TEXT NOT NULL,
            plan_digest TEXT NOT NULL, PRIMARY KEY(scope,feedback,domain), UNIQUE(scope,task))""",
    """CREATE TABLE IF NOT EXISTS k06_publications(scope TEXT, task TEXT, release TEXT NOT NULL, binding TEXT NOT NULL,
            PRIMARY KEY(scope,task))""",
    """CREATE TABLE IF NOT EXISTS k06_requirements(scope TEXT, parent TEXT, child TEXT, criterion TEXT,
            requirement TEXT NOT NULL, PRIMARY KEY(scope,parent,child,criterion))""",
    """CREATE TABLE IF NOT EXISTS k06_assemblies(scope TEXT, source TEXT, bundle TEXT, evidence TEXT NOT NULL,
            PRIMARY KEY(scope,source,bundle))""",
)


@dataclass(frozen=True)
class TaskPlan:
    """Trusted domain task binder, never model-authored task authority."""
    kind: str
    input_refs: tuple = ()
    goal_criteria: tuple | dict = ()

    @classmethod
    def for_domain(cls, domain):
        return cls(domain.descriptor.task_types[0], tuple(domain.task_inputs), deepcopy(domain.goal_criteria))


class ResearchReconciler:
    """Local control-plane registration; projects durable, bounded runtime failures.

    The configured SQLite or PostgreSQL F02 adapter uses one transaction for the consumer
    cursor, feedback receipts and task outbox. It never acknowledges an external
    broker, edits a rule, auto-activates a bundle or invokes a model.
    """

    def __init__(self, session, flow, *, existing=False):
        self.session, self.flow = session, flow
        self.scope, self.key = session.scope, session.scope_key
        self.stream = validate_id(flow.research_stream_id)
        session.require_role("control", "operator", "scheduler")
        session.authorize("research.reconcile")
        with session.atomic() as db:
            if existing:
                _check(isinstance(db,sqlite3.Connection),'feedback.occurrence_mode_backend')
                tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                _check({'k06_cursors','k06_feedback','k06_occurrences','k06_work','k06_publications','k06_requirements','k06_assemblies','k06_source_mode'}<=tables,'feedback.occurrence_mode_fence')
            else:
                for stmt in _SCHEMA:db.execute(stmt)
                if isinstance(db,sqlite3.Connection):
                    for stmt in _MODE_SCHEMA:db.execute(stmt)

    def _authorize(self, action, uid=None, kind="runtime_feedback"):
        self.session.require_role("control", "operator", "scheduler")
        self.session.authorize(action, subject={"kind": kind, "id": validate_id(uid),
                                               "scope": self.scope} if uid else None)

    def _live_mode(self,source,operator_id,origin_policy_digest,*,require_active):
        _check(token(source) and live_origin.digest(origin_policy_digest),'feedback.occurrence_mode_binding')
        with self.flow._tx():cfg=live_origin.policy_for(self.flow.db,canonical_json(self.scope),source)
        _check(cfg is not None and cfg[1]==origin_policy_digest and cfg[0]['runtime_stream_id']==self.stream and cfg[0]['operator_id']==operator_id,'feedback.occurrence_mode_origin')
        p=cfg[0]
        if require_active:_check(not cfg[3] and self.flow._now()<p['expires_at_epoch'],'feedback.occurrence_mode_inactive')
        return {'format':_OCCURRENCE_FORMAT,'scope':self.scope,'stream_id':self.stream,'source':source,'operator_id':operator_id,'origin_policy_digest':origin_policy_digest,'generation_id':p['generation_id'],'collector_config_sha256':p['collector_config_sha256'],'classification':p['classification'],'identity_mode':_OCCURRENCE_MODE}

    def _mode(self,db,source):
        if not isinstance(db,sqlite3.Connection):
            # P1 bridge owns imported occurrence-mode metadata in PostgreSQL.
            # Do not let the existing grouped producer reinterpret that stream.
            _check(db.execute('SELECT 1 FROM k06_source_mode WHERE scope=? AND stream=? AND source=?',
                              (self.key,self.stream,source)).fetchone() is None,
                   'feedback.occurrence_mode_backend')
            return None
        row=db.execute('SELECT body,digest FROM k06_source_mode WHERE scope=? AND stream=? AND source=?',(self.key,self.stream,source)).fetchone()
        if row is None:return None
        p=load_json(row[0]);_check(type(p) is dict and set(p)==_MODE_FIELDS and content_digest(p)==row[1],'feedback.occurrence_mode_integrity')
        _check(p==self._live_mode(source,p['operator_id'],p['origin_policy_digest'],require_active=False),'feedback.occurrence_mode_integrity')
        names={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='trigger'")};_check(_MODE_TRIGGERS<=names,'feedback.occurrence_mode_fence')
        return p,row[1]

    def configure_live_occurrence_mode(self,source,operator_id,origin_policy_digest,*,authorize):
        """Explicit fresh live stream: one feedback and owner task per occurrence.

        Irreversible within that runtime stream. Never rewrite a grouped cursor or
        existing feedback/task. This is local identity only, not provider consent.
        """
        _check(authorize is True and operator_id==self.session.principal_id,'feedback.occurrence_mode_approval')
        self.session.require_role('owner');self._authorize('feedback.consume')
        candidate=self._live_mode(source,operator_id,origin_policy_digest,require_active=True);d=content_digest(candidate)
        with self.session.atomic() as db:
            _check(isinstance(db,sqlite3.Connection),'feedback.occurrence_mode_backend')
            old=self._mode(db,source)
            if old:_check(old==(candidate,d),'feedback.occurrence_mode_conflict');return candidate
            _check(db.execute('SELECT 1 FROM k06_cursors WHERE scope=? AND stream=? AND source=?',(self.key,self.stream,source)).fetchone() is None,'feedback.occurrence_mode_fresh_required')
            # Defend against incomplete/externally imported cursor state too.
            _check(db.execute("SELECT 1 FROM k06_feedback WHERE scope=? AND json_extract(origin,'$.stream_id')=? AND json_extract(origin,'$.source')=? LIMIT 1",(self.key,self.stream,source)).fetchone() is None,'feedback.occurrence_mode_fresh_required')
            db.execute('INSERT INTO k06_source_mode VALUES(?,?,?,?,?)',(self.key,self.stream,source,_json(candidate),d))
        return candidate

    def occurrence_mode(self,source):
        self._authorize('feedback.consume');_check(token(source),'feedback.source')
        with self.session.atomic() as db:cfg=self._mode(db,source)
        return cfg[0] if cfg else None

    def _signal(self, db, feedback_id):
        self._authorize("feedback.read", feedback_id)
        row = db.execute("SELECT origin,fingerprint FROM k06_feedback WHERE scope=? AND id=?",
                         (self.key, feedback_id)).fetchone()
        _check(row is not None, "feedback.not_found")
        origin = load_json(row[0])
        _check(origin["scope"] == self.scope and origin["stream_id"] == self.stream, "feedback.scope")
        cfg=self._mode(db,origin["source"])
        if cfg:_check(origin.get("identity_mode")==_OCCURRENCE_MODE and origin.get("mode_digest")==cfg[1] and content_digest(origin)==row[1],"feedback.occurrence_mode_integrity")
        else:_check("identity_mode" not in origin,"feedback.occurrence_mode_integrity")
        return _version(self.scope, "runtime_feedback", feedback_id, content_digest(origin)), origin

    def _enqueue(self, db, feedback_id, domain, plan):
        signal, origin = self._signal(db, feedback_id)
        _check(origin["outcome"] in _ROUTE, "feedback.non_research_outcome")
        _check(domain in _DOMAINS and isinstance(plan, TaskPlan), "feedback.plan")
        _check(type(plan.input_refs) is tuple and isinstance(plan.goal_criteria, (tuple, list, dict)) and
               len(plan.input_refs) <= 32 and len(plan.goal_criteria) <= 32, "feedback.plan")
        inputs = list(deepcopy(plan.input_refs))
        goals = deepcopy(plan.goal_criteria) if isinstance(plan.goal_criteria, dict) else list(deepcopy(plan.goal_criteria))
        plan_digest = content_digest({"kind": plan.kind, "inputs": inputs, "goals": goals})
        row = db.execute("SELECT task,plan_digest FROM k06_work WHERE scope=? AND feedback=? AND domain=?",
                         (self.key, feedback_id, domain)).fetchone()
        if row:
            _check(row[1] == plan_digest, "feedback.plan_conflict")
            return self.session.get_task(row[0])
        tid = _id()
        task = self.session.create_task(tid, owner_domain=domain, kind=plan.kind, operation_id=_id(),
                                        trigger_ref=signal, input_refs=inputs or [signal], goal_criteria=goals)
        db.execute("INSERT INTO k06_work VALUES(?,?,?,?,?)", (self.key, feedback_id, domain, tid, plan_digest))
        return task

    def collect(self, source, *, limit=32, task_plan: Callable | None = None):
        """Consume one bounded page. Legacy repeats share work; explicitly marked live streams do not.

        Without an approved family classifier two unlike unknown rows must not
        be called the same grammar. Coalesce only equal source/content, exact
        bundle, outcome and diagnostics. An observation is never deduplicated
        out of the runtime. A trusted task_plan(origin, domain) can supply pins;
        it must be read-only and must not invoke a provider.
        """
        _check(token(source), "feedback.source")
        self._authorize("feedback.consume")
        receipts = []
        with self.session.atomic() as db:
            mode=self._mode(db,source)
            cursor = db.execute("SELECT seq FROM k06_cursors WHERE scope=? AND stream=? AND source=?",
                                (self.key, self.stream, source)).fetchone()
            failures = self.flow.research_failures(self.scope, source, after=cursor[0] if cursor else 0, limit=limit)
            for f in failures:
                self._authorize("feedback.consume", f["observation_id"], "observation")
                pin = f["pin"]
                _check(pin["scope"] == self.scope and pin["source_id"] == source, "feedback.scope")
                key = {"scope": self.scope, "stream_id": self.stream, "source": source, "pin": pin,
                       "outcome": f["outcome"], "input_digest": f["input_digest"],
                       "diagnostics_digest": f["diagnostics_digest"], "matches_digest": f["matches_digest"]}
                if mode:
                    att=live_origin.read(self.flow,self.scope,source,f['observation_id'])
                    # If hot input was retired before K06 scan, origin metadata is
                    # unavailable. Keep exact per-occurrence local feedback identity,
                    # not a grant; later materialization will independently deny it.
                    if att is not None:_check(att['policy_digest']==mode[0]['origin_policy_digest'] and att['input_digest']==f['input_digest'] and att['runtime_stream_id']==self.stream,'feedback.occurrence_mode_origin')
                    key.update(identity_mode=_OCCURRENCE_MODE,mode_digest=mode[1],observation_id=f['observation_id'],attempt=f['attempt'])
                fingerprint = content_digest(key)
                hit = db.execute("SELECT id FROM k06_feedback WHERE scope=? AND fingerprint=?",
                                 (self.key, fingerprint)).fetchone()
                fid = hit[0] if hit else _id()
                if not hit:
                    origin = {**key, "observation_id": f["observation_id"], "attempt": f["attempt"]}
                    self._authorize("feedback.create", fid)
                    db.execute("INSERT INTO k06_feedback VALUES(?,?,?,?)", (self.key, fid, fingerprint, _json(origin)))
                else:
                    _, origin = self._signal(db, fid)
                owner = _ROUTE.get(f["outcome"])
                if owner and task_plan and not db.execute("SELECT 1 FROM k06_work WHERE scope=? AND feedback=? AND domain=?",
                                                          (self.key, fid, owner)).fetchone():
                    plan = task_plan(deepcopy(origin), owner)
                    # No approved material/goal: the durable feedback ref is work
                    # awaiting a binding. Never mint a permanently unrunnable F02 task.
                    if plan is not None:
                        self._enqueue(db, fid, owner, plan)
                self._authorize("feedback.read", fid)
                db.execute("INSERT INTO k06_occurrences VALUES(?,?,?,?,?,NULL) ON CONFLICT(scope,stream,observation,revision) DO NOTHING",
                           (self.key, self.stream, f["observation_id"], f["attempt"], fid))
                receipts.append(self.lookup(f["observation_id"], f["attempt"]))
            if failures:
                db.execute("""INSERT INTO k06_cursors VALUES(?,?,?,?) ON CONFLICT(scope,stream,source)
                              DO UPDATE SET seq=excluded.seq""", (self.key, self.stream, source, failures[-1]["sequence"]))
        return receipts

    def lookup(self, observation_id, attempt):
        self._authorize("feedback.read", observation_id, "observation")
        _check(type(attempt) is int and attempt >= 1, "feedback.attempt")
        with self.session.atomic() as db:
            row = db.execute("""SELECT feedback,resolution FROM k06_occurrences
                                WHERE scope=? AND stream=? AND observation=? AND revision=?""",
                             (self.key, self.stream, observation_id, attempt)).fetchone()
            _check(row is not None, "feedback.not_found")
            signal, origin = self._signal(db, row[0])
            if origin.get("identity_mode")==_OCCURRENCE_MODE:_check(origin["observation_id"]==observation_id and origin["attempt"]==attempt,"feedback.occurrence_mode_integrity")
            domain = _ROUTE.get(origin["outcome"])
            work = db.execute("SELECT task FROM k06_work WHERE scope=? AND feedback=? AND domain=?",
                              (self.key, row[0], domain)).fetchone()
            task = self.session.get_task(work[0]) if work else None
            t = _task_ref(self.scope, task["task_id"]) if task else None
            return {"feedback_ref": signal, "observation_id": observation_id, "attempt": attempt,
                    "owner_domain": domain, "outcome": origin["outcome"], "source": origin["source"],
                    "status": "resolved" if row[1] else "open" if task else "awaiting_plan" if domain else "blocked",
                    "task_ref": t, "workflow_id": workflow_id(t) if t else None,
                    "resolution": load_json(row[1]) if row[1] else None}

    def related_task(self, feedback_id, domain, plan):
        self._authorize("feedback.enqueue", feedback_id)
        with self.session.atomic() as db:
            return self._enqueue(db, feedback_id, domain, plan)

    def task_binding(self, task_id):
        """Read trusted K06 membership before scheduling an operator-bound owner."""
        self._authorize("feedback.read", task_id, "task")
        task=self.session.get_task(task_id)
        with self.session.atomic() as db:
            member=db.execute("SELECT feedback,domain FROM k06_work WHERE scope=? AND task=?",
                              (self.key,task_id)).fetchone()
            _check(member is not None and member[1]==task["owner_domain"],"feedback.unowned_task")
            signal,origin=self._signal(db,member[0])
            _check(task.get("trigger_ref")==signal,"feedback.origin")
            return {"feedback_ref":signal,"source":origin["source"],"owner_domain":member[1]}
 
    def recover_pending(self, source, *, after=0, limit=32):
        """Read-only bounded recovery walk for committed issues awaiting a plan.

        This scan has its own caller cursor and never advances the intake cursor.
        Each page may have zero pending issues; continue through `next_after`
        while not done. Multiple occurrences can point to one feedback identity.
        """
        _check(token(source), "feedback.source")
        self._authorize("feedback.consume")
        with self.session.atomic() as db:
            row = db.execute("SELECT seq FROM k06_cursors WHERE scope=? AND stream=? AND source=?",
                             (self.key, self.stream, source)).fetchone()
            high = row[0] if row else 0
            page = self.flow.research_failures(self.scope, source, after=after, limit=limit)
            seen, pending, last = set(), [], after
            for entry in page:
                if entry["sequence"] > high:
                    break  # not committed in F02; never move a recovery cursor past it
                last = entry["sequence"]
                receipt = self.lookup(entry["observation_id"], entry["attempt"])
                fid = receipt["feedback_ref"]["entity"]["id"]
                if receipt["status"] == "awaiting_plan" and fid not in seen:
                    pending.append(receipt)
                    seen.add(fid)
            return {"pending": pending, "next_after": last, "done": last >= high}

    def read_input(self, observation_id, attempt, *, authorize_material):
        """Explicit local research material access, never a model-transfer permission."""
        signal = self.lookup(observation_id, attempt)
        self._authorize("feedback.material", observation_id, "observation")
        with self.session.atomic() as db:
            _, origin = self._signal(db, signal["feedback_ref"]["entity"]["id"])
        _check(callable(authorize_material) and authorize_material(deepcopy(signal)) is True, "feedback.material_denied")
        return self.flow.research_input(self.scope, origin["source"], observation_id, attempt, origin["input_digest"])

    def bind_publication(self, task_id, registry_session, release_ref, *, read_validated_rule):
        """Bind a published exact native rule to the *actual* F03 terminal result.

        read_validated_rule(task_id, candidate_ref) is a trusted owner read, not
        a model or incoming claim. Registry.read requires a published version;
        a crash after publication is recovered by repeating this read-only bind.
        """
        self._authorize("feedback.bind", task_id, "task")
        _check(isinstance(release_ref, dict) and release_ref.get("scope") == self.scope
               and registry_session.scope == self.scope, "feedback.scope")
        task = self.session.get_task(task_id)
        _check(task["state"] == "SUCCEEDED" and len(task["result_refs"]) == 1 and task.get("evidence_refs"),
               "feedback.unverified_task")
        candidate = task["result_refs"][0]
        record = registry_session.read(release_ref)
        r = record["ref"]
        _check(r == release_ref and r["scope"] == self.scope and r["domain"] == task["owner_domain"] and
               r["kind"] == "rule" and record.get("evidence"), "feedback.unverified_release")
        native = read_validated_rule(task_id, deepcopy(candidate))
        _check(_json(native) == _json(record["content"]), "feedback.candidate_mismatch")
        from .knowledge_registry import to_version_ref
        # K04 drafts *are* K01 candidate identities. Equal native instructions
        # alone cannot substitute different evidence, catalog pins or metadata.
        # Initial K03 drafts live in the independent Parser owner store.
        if (task["owner_domain"] != "parser" or native.get("format") == "ares.parser/1.1.0"
                or candidate["entity"]["kind"] == "release"):
            published = candidate["entity"]["kind"] == "release"
            _check(candidate == to_version_ref(r, published=published), "feedback.candidate_mismatch")
        release = to_version_ref(r, published=True)
        binding = {"candidate": candidate, "release": release, "registry_ref": r,
                   "evidence": task["evidence_refs"], "native": ref(native)}
        with self.session.atomic() as db:
            self._authorize("feedback.bind", task_id, "task")
            member = db.execute("SELECT feedback FROM k06_work WHERE scope=? AND task=?", (self.key, task_id)).fetchone()
            _check(member is not None, "feedback.unowned_task")
            self._signal(db, member[0])
            prior = db.execute("SELECT binding FROM k06_publications WHERE scope=? AND task=?",
                               (self.key, task_id)).fetchone()
            _check(not prior or prior[0] == _json(binding), "feedback.publication_conflict")
            db.execute("INSERT INTO k06_publications VALUES(?,?,?,?) ON CONFLICT(scope,task) DO NOTHING",
                       (self.key, task_id, _json(r), _json(binding)))
        return binding

    def publish_terminal(self, task_id, writer, publisher, *, expected_head=None):
        """A downstream F03 task finished an exact K01 candidate/release, not a draft slot.

        F03 may validate any of several staged drafts or find a published version
        without drafting. Pick only its immutable terminal result. A retry after
        publication reads back the same version before binding, never another slot.
        """
        self._authorize("feedback.bind", task_id, "task")
        _check(writer.scope == publisher.scope == self.scope, "feedback.scope")
        task = self.session.get_task(task_id)
        _check(task["state"] == "SUCCEEDED" and len(task["result_refs"]) == 1
               and task.get("evidence_refs"), "feedback.unverified_task")
        terminal = task["result_refs"][0]
        selected = writer.resolve_version(terminal)
        _check(selected["scope"] == self.scope and selected["domain"] == task["owner_domain"]
               and selected["kind"] == "rule", "feedback.unverified_release")
        rec = writer.read(selected) if terminal["entity"]["kind"] == "release" else writer.read_candidate(selected)
        _check(rec["ref"] == selected and rec.get("evidence"), "feedback.unverified_release")
        # Graph assets require their dedicated owner terminal validator and
        # explicit approved teaching/control publication, then exact binding.
        _check(rec["content"].get("format") != "ares.parser/1.1.0", "feedback.graph_terminal_owner_required")
        # Check ownership of the business task *before* invoking a separate publisher.
        with self.session.atomic() as db:
            member = db.execute("SELECT feedback FROM k06_work WHERE scope=? AND task=?", (self.key, task_id)).fetchone()
            _check(member is not None, "feedback.unowned_task")
            self._signal(db, member[0])
        if rec["ordinal"] is None:
            actual = publisher.publish(selected, expected_head=expected_head, operation_id="release." + selected["digest"])
            _check(actual == selected, "feedback.unverified_release")
        def exact(tid, candidate):
            _check(tid == task_id and candidate == terminal and writer.resolve_version(candidate) == selected,
                   "feedback.candidate_mismatch")
            return rec["content"]
        self.bind_publication(task_id, writer, selected, read_validated_rule=exact)
        return selected

    def require_neighbor(self, workflow, parent_id, child_id, *, capability_kind, criterion_ref):
        """Create F02's directed requirement and park the parent without a resource slot."""
        self._authorize("feedback.require", parent_id, "task")
        _check(workflow.session is self.session, "feedback.workflow_scope")
        _check(token(capability_kind), "feedback.capability")
        criterion_ref = validate_contract("VersionRef", criterion_ref)
        _check(criterion_ref["entity"]["scope"] == self.scope and "content_digest" in criterion_ref,
               "feedback.criterion_scope")
        key = (self.key, parent_id, child_id, content_digest([capability_kind, criterion_ref]))
        with self.session.atomic() as db:
            parent, child = self.session.get_task(parent_id), self.session.get_task(child_id)
            _check(parent.get("trigger_ref") and parent["trigger_ref"] == child.get("trigger_ref"), "feedback.origin")
            membership = db.execute("SELECT feedback FROM k06_work WHERE scope=? AND task IN (?,?)",
                                    (self.key, parent_id, child_id)).fetchall()
            _check(len(membership) == 2 and membership[0][0] == membership[1][0], "feedback.unowned_task")
            signal, _ = self._signal(db, membership[0][0])
            _check(signal == parent["trigger_ref"], "feedback.origin")
            prior = db.execute("""SELECT requirement FROM k06_requirements
                                  WHERE scope=? AND parent=? AND child=? AND criterion=?""", key).fetchone()
            if prior:
                return self.session.get_requirement(prior[0])
            rid = _id()
            req = self.session.create_requirement(rid, source_task_id=parent_id, target_task_id=child_id,
                    requester_domain=parent["owner_domain"], target_domain=child["owner_domain"], operation_id=_id(),
                    criteria=[{"capability_kind": capability_kind, "criterion_ref": criterion_ref}],
                    capability_kind=capability_kind, origin_input_ref=parent["trigger_ref"])
            workflow.wait_dependency(parent_id, rid, expected_revision=parent["revision"],
                                     operation_id=_id(), epoch=parent["current_epoch"] if parent["active_attempt_id"] else None)
            db.execute("INSERT INTO k06_requirements VALUES(?,?,?,?,?)", (*key, rid))
            return req

    def close_neighbor(self, workflow, requirement_id, registry_session, *, parent_recheck):
        """The child's published release can wake a parent, never pass its task.

        The requester-owned predicate receives the parent task, its *stored*
        criterion, exact re-read release and independently pinned evidence.
        Return True only after rerunning the parent criterion on its own input.
        """
        _check(workflow.session is self.session and callable(parent_recheck), "feedback.workflow_scope")
        self._authorize("feedback.require", requirement_id, "requirement")
        with self.session.atomic() as db:
            req = self.session.get_requirement(requirement_id)
            owned = db.execute("SELECT 1 FROM k06_requirements WHERE scope=? AND requirement=?",
                               (self.key, requirement_id)).fetchone()
            _check(owned is not None, "feedback.unowned_requirement")
            row = db.execute("SELECT binding FROM k06_publications WHERE scope=? AND task=?",
                             (self.key, req["target_task_id"])).fetchone()
            _check(row is not None, "feedback.release_missing")
            _check(registry_session.scope == self.scope, "feedback.scope")
            binding = load_json(row[0])
            child = self.session.get_task(req["target_task_id"])
            _check(child["state"] == "SUCCEEDED" and child["result_refs"] == [binding["candidate"]],
                   "feedback.unverified_task")
            record = registry_session.read(binding["registry_ref"])
            _check(record["ref"]["scope"] == self.scope and record["ref"]["domain"] == req["target_domain"]
                   and ref(record["content"]) == binding["native"], "feedback.unverified_release")
            if req["state"] != "SATISFIED":
                _check(req["state"] == "REQUESTED", "feedback.requirement_state")
                for state in ("ACCEPTED", "IN_PROGRESS", "VERIFICATION", "SATISFIED"):
                    args = {"resolved_artifact_refs": [binding["release"]],
                            "resolved_evidence_refs": binding["evidence"]} if state == "SATISFIED" else {}
                    req = self.session.transition_requirement(requirement_id, state, expected_revision=req["revision"],
                                                              operation_id=_id(), **args)
            parent = self.session.get_task(req["source_task_id"])
            if parent["state"] not in ("WAIT_DEPENDENCY", "PAUSED"):
                return parent
            def check(task, requirement):
                return (requirement["resolved_artifact_refs"] == [binding["release"]]
                        and requirement["resolved_evidence_refs"] == binding["evidence"]
                        and parent_recheck(task, requirement["criteria"][0], deepcopy(record)) is True)
            return workflow.signal_requirement(parent["task_id"], requirement_id, expected_revision=parent["revision"],
                                               operation_id=_id(), recheck=check)

    def admit(self, registry_session, bundles, source, releases, *, suite_digest, previous_pin):
        """Record an independently gated assembly and its exact local closure; no activation."""
        self._authorize("feedback.assemble")
        assembly = admit_releases(registry_session, bundles, self.scope, source, releases,
                                  suite_digest=suite_digest, previous_pin=previous_pin)
        key = (self.key, source, assembly["pin"]["bundle_id"])
        evidence = {"pin": assembly["pin"], "suite_digest": suite_digest, "previous_pin": previous_pin,
                    "rule_refs": sorted(assembly["rule_refs"], key=_json), "closure": sorted(assembly["closure"], key=_json)}
        with self.session.atomic() as db:
            self._authorize("feedback.assemble")
            prior = db.execute("SELECT evidence FROM k06_assemblies WHERE scope=? AND source=? AND bundle=?",
                               key).fetchone()
            _check(not prior or prior[0] == _json(evidence), "release.binding_conflict")
            db.execute("INSERT INTO k06_assemblies VALUES(?,?,?,?) ON CONFLICT(scope,source,bundle) DO NOTHING", (*key, _json(evidence)))
        return evidence

    def assembly(self, source, bundle_id):
        """Read exact persisted K06 assembly, not an activation authorization."""
        _check(token(source), "feedback.source")
        _check(type(bundle_id) is str and len(bundle_id) == 64 and all(c in "0123456789abcdef" for c in bundle_id),
               "release.bundle")
        self._authorize("feedback.assemble")
        with self.session.atomic() as db:
            row=db.execute("SELECT evidence FROM k06_assemblies WHERE scope=? AND source=? AND bundle=?",
                           (self.key,source,bundle_id)).fetchone()
            if row is None:
                return None
            evidence=load_json(row[0])
            pin=evidence["pin"]
            _check(pin["scope"]==self.scope and pin["source_id"]==source and pin["bundle_id"]==bundle_id,
                   "release.binding_conflict")
            return evidence

    def activate(self, registry_session, bundles, pin, *, expected_bundle_id, operation_id):
        """Explicit installation CAS after verifying the persisted assembly and still-current pins.

        K01 and F07 have independent owners. This read preflight is not a
        distributed transaction with a concurrent knowledge publisher.
        """
        self._authorize("feedback.activate")
        _check(pin.get("scope") == self.scope and registry_session.scope == self.scope, "release.scope")
        with self.session.atomic() as db:
            row = db.execute("SELECT evidence FROM k06_assemblies WHERE scope=? AND source=? AND bundle=?",
                             (self.key, pin["source_id"], pin["bundle_id"])).fetchone()
            _check(row is not None, "feedback.unbound_bundle")
            evidence = load_json(row[0])
            previous = evidence["previous_pin"]
            _check(evidence["pin"] == pin and (previous["bundle_id"] if previous else None) == expected_bundle_id,
                   "release.binding_conflict")
        receipt = bundles.activation_receipt(self.scope, pin["source_id"], operation_id)
        if receipt is not None:
            _check(receipt == {"kind": "activate", "expected_bundle_id": expected_bundle_id, "pin": pin},
                   "release.activation_operation_conflict")
            # Reauthorise historical access. This is readback of a past operation,
            # not authorization to activate a now-stale bundle or move the pointer again.
            for r in evidence["closure"]:
                registry_session.get_metadata(r)
            return receipt["pin"]
        for r in evidence["closure"]:
            _current(registry_session, r)
        return bundles.activate(self.scope, pin["source_id"], pin["bundle_id"], expected_bundle_id, operation_id)

    def replay(self, observation_id, failed_attempt, *, pin, operation_id, validate_complete=None):
        """Explicit, same-observation replay; only an actual complete attempt resolves this occurrence."""
        signal = self.lookup(observation_id, failed_attempt)
        self._authorize("feedback.replay", observation_id, "observation")
        _check(pin.get("scope") == self.scope and pin.get("source_id") == signal["source"], "feedback.scope")
        with self.session.atomic() as db:
            fid = signal["feedback_ref"]["entity"]["id"]
            _, origin = self._signal(db, fid)
            row = db.execute("SELECT evidence FROM k06_assemblies WHERE scope=? AND source=? AND bundle=?",
                             (self.key, signal["source"], pin["bundle_id"])).fetchone()
            _check(row is not None, "feedback.unbound_bundle")
            evidence = load_json(row[0])
            publications = db.execute("""SELECT w.task,p.binding FROM k06_work w LEFT JOIN k06_publications p
                    ON p.scope=w.scope AND p.task=w.task WHERE w.scope=? AND w.feedback=?""", (self.key, fid)).fetchall()
            _check(bool(publications) and evidence["pin"] == pin, "feedback.release_missing")
            bindings = []
            for task, binding in publications:
                self.session.get_task(task)
                _check(binding is not None, "feedback.release_missing")
                b = load_json(binding)
                _check(b["registry_ref"] in evidence["rule_refs"], "feedback.release_not_in_bundle")
                bindings.append(b)
        _check(pin["bundle_id"] != origin["pin"]["bundle_id"], "feedback.unchanged_bundle")
        if signal["resolution"] and signal["resolution"]["operation_id"] != operation_id:
            raise ReconcileError("feedback.already_resolved")
        replayed = self.flow.replay(self.scope, observation_id, operation_id, expected_pin=pin)
        if replayed["outcome"] == "complete":
            _check(replayed["observation_id"] == observation_id and replayed["attempt"] > failed_attempt
                   and replayed["pin"] == pin, "feedback.replay_mismatch")
            versions = self.flow.interpretation_versions(self.scope, observation_id, replayed["attempt"])
            _check(all(versions[b["registry_ref"]["domain"]] == b["native"] for b in bindings),
                   "feedback.replay_rule_mismatch")
            if validate_complete is not None:
                _check(callable(validate_complete), "feedback.replay_validation")
                exact=[a for a in self.flow.history(self.scope,observation_id)
                       if a["operation_id"]==operation_id and a["attempt"]==replayed["attempt"] and a["pin"]==pin]
                _check(len(exact)==1, "feedback.replay_mismatch")
                # A trusted local supervised replay may impose a stricter
                # independently authored semantic check before K06 resolution.
                if validate_complete(deepcopy(exact[0])) is not True:
                    return replayed
            proof = {"operation_id": operation_id, "attempt": replayed["attempt"], "pin": pin}
            with self.session.atomic() as db:
                self._authorize("feedback.replay", observation_id, "observation")
                cur = db.execute("""UPDATE k06_occurrences SET resolution=? WHERE scope=? AND stream=? AND observation=?
                                    AND revision=? AND (resolution IS NULL OR resolution=?)""",
                                 (_json(proof), self.key, self.stream, observation_id, failed_attempt, _json(proof)))
                _check(cur.rowcount == 1, "feedback.resolution_conflict")
        return replayed


def _current(registry_session, r):
    _check(registry_session.head(r["kind"], r["id"], domain=r["domain"]) == r, "release.stale_dependency")


def _taxonomy_module_dependencies(rule, direct, scope):
    """Resolve native module pins against exact direct K01 release records.

    The registry manifest digest and native definition digest are different
    authorities. Never search by id/version or manufacture a release reference.
    The owner class contract and every referenced module definition must be
    directly pinned by the published 1.1 mapping, in addition to its normalizer.
    """
    nonrules = [rec for rec in direct if rec["ref"]["kind"] != "rule"]
    from .semantic_class import CLASS_FORMAT, SOURCE_FORMAT, is_semantic_catalog, check_semantic_catalog, check_source_binding
    if is_semantic_catalog(nonrules):
        from .domains.rules import DomainError
        try:
            cat=check_semantic_catalog(nonrules)
            up=next(rec["content"] for rec in direct if rec["ref"]["kind"]=="rule" and rec["ref"]["domain"]=="normalization")
            check_source_binding(cat,up)
            cls=cat["class"]
            _check((rule["class_id"],rule["class_version"],rule["condition"],rule["core"],rule["modules"])==
                (cls["id"],cls["version"],cls["condition"],cls["roles"],cls["modules"]),"release.module_class")
            return [rec for rec in nonrules if rec["content"].get("format")=="ares.taxonomy.module/1.0.0"]
        except (DomainError, KeyError, TypeError, ValueError, StopIteration):
            raise ReconcileError("release.module_class") from None
    classes, modules = [], []
    for rec in nonrules:
        r, body = rec["ref"], rec["content"]
        _check(type(body) is dict and r["scope"] == scope and r["domain"] == "taxonomy" and r["kind"] == "dictionary",
               "release.module_dependency")
        if body.get("format") == "ares.research.dictionary/1.1.0" and body.get("family") == "class":
            classes.append(rec)
        elif body.get("format") == "ares.taxonomy.module/1.0.0":
            _check((r["id"],r["version"]) == (body.get("id"),body.get("version")) and not rec["dependencies"],
                   "release.module_identity")
            modules.append(rec)
        else:
            raise ReconcileError("release.module_dependency")
    _check(len(classes) == 1, "release.module_class")
    class_rec=classes[0]
    cls = class_rec["content"]
    _check((cls.get("contract_id"),cls.get("contract_version")) ==
           (class_rec["ref"]["id"],class_rec["ref"]["version"]) and
           sorted(map(_json,class_rec["dependencies"]))==sorted(_json(rec["ref"]) for rec in modules),
           "release.module_class")
    _check((cls.get("id"),cls.get("version")) == (rule.get("class_id"),rule.get("class_version")) and
           cls.get("condition") == rule.get("condition") and cls.get("roles") == rule.get("core") and
           cls.get("modules") == rule.get("modules"), "release.module_class")
    attachments = rule.get("modules")
    _check(type(attachments) is list and bool(attachments), "release.module_dependency")
    native = [a.get("module_ref") for a in attachments if type(a) is dict]
    _check(len(native) == len(attachments) and all(isinstance(x,dict) and set(x)=={"id","version","digest"} for x in native)
           and all(type(x[k]) is str for x in native for k in ("id","version","digest")),
           "release.module_dependency")
    _check(len({x["id"] for x in native}) == len(native) and len(modules) == len(native),
           "release.module_multiple_versions")
    found = [ref(rec["content"]) for rec in modules]
    _check(len({x["id"] for x in found}) == len(found), "release.module_multiple_versions")
    _check(sorted(map(_json,native)) == sorted(map(_json,found)), "release.module_native_ref")
    return modules


def admit_releases(registry_session, bundles, scope, source, releases, *, suite_digest, previous_pin):
    """Read exact published closure, verify native upstream pins, compile and gate.

    The baseline may be an existing F07 bundle; its controls cannot be dropped.
    Caller freezes the independent full suite *before* admission. No activation.
    """
    from .normalization_chain import CHAIN_RULE_FORMAT,CHAIN_PROFILE_FORMAT
    from .normalization_knowledge import lower_profile
    _check(isinstance(releases, (tuple, list)) and 0 < len(releases) <= 96 and token(source), "release.selection")
    groups = {v: {} for v in _DOMAINS.values()}
    previous_id = None
    if previous_pin is not None:
        _check(previous_pin["scope"] == scope and previous_pin["source_id"] == source, "release.scope")
        previous_id = previous_pin["bundle_id"]
        for group, values in bundles.rules(previous_pin).items():
            # Definitions are not ordinary domain rules. A retained v1.1
            # mapping needs its exact current K01 release and dependencies
            # selected again below; never inherit opaque native module or Parser component bodies.
            if group not in ("module_definitions", "parser_components"):
                _check(group in groups, "release.native_identity")
                groups[group].update((r["id"], r) for r in values)

    visited, visiting, selected = {}, set(), {}
    selected_modules = {}
    selected_components = {}
    def visit(r):
        key = _json(r)
        if key in visited:
            return visited[key]
        _check(key not in visiting and len(visited) + len(visiting) < 256, "release.closure")
        _check(r.get("scope") == scope, "release.scope")
        _check(registry_session.scope == scope, "release.scope")
        visiting.add(key)
        rec = registry_session.read(r)
        _check(rec["ref"] == r, "release.ref")
        _current(registry_session, r)
        direct = [visit(dep) for dep in rec["dependencies"]]
        if r["kind"] == "rule":
            d, rule = r["domain"], rec["content"]
            _check(type(rule) is dict, "release.native_identity")
            valid_format = rule.get("format") == f"ares.{d}/1.0.0" or (
                d == "taxonomy" and rule.get("format") == "ares.taxonomy/1.1.0") or (
                d == "normalization" and rule.get("format") == CHAIN_RULE_FORMAT) or (
                d == "parser" and rule.get("format") == "ares.parser/1.1.0")
            _check(d in _DOMAINS and valid_format and
                   (r["id"], r["version"]) == (rule["id"], rule["version"]), "release.native_identity")
            _check((d != "parser" or rule["source"] == source), "release.source")
            upstream = {"normalization": "parser", "taxonomy": "normalization"}.get(d)
            rules = [dep for dep in direct if dep["ref"]["kind"] == "rule"]
            if upstream:
                _check(len(rules) == 1 and rules[0]["ref"]["domain"] == upstream and
                       rule[upstream] == ref(rules[0]["content"]), "release.upstream")
            else:
                _check(not rules, "release.upstream")
            if d=="normalization" and rule["format"]==CHAIN_RULE_FORMAT:
                profiles=[dep for dep in direct if dep["ref"]["kind"]=="component" and
                    dep["ref"]["domain"]=="normalization" and dep["content"].get("format")==CHAIN_PROFILE_FORMAT]
                _check(len(profiles)==1 and len(direct)==2,"release.chain_profile_dependency")
                profile=profiles[0]["content"]
                _check(profile["parser"]==rules[0]["ref"],"release.chain_profile_parser")
                try:
                    lowered=lower_profile(profile,scope,lambda pin:visited[_json(pin)])
                except (ValueError,KeyError,TypeError,AttributeError):
                    raise ReconcileError("release.chain_native_lowering") from None
                _check(_json(lowered)==_json(rule),"release.chain_native_lowering")
            if d == "parser" and rule["format"] == "ares.parser/1.1.0":
                from .parser_graph_knowledge import resolve_graph_release
                try:
                    components, _ = resolve_graph_release(rec, lambda pin: visited[_json(pin)], scope=scope)
                except (ValueError, KeyError, TypeError, RecursionError):
                    raise ReconcileError("release.graph_dependency") from None
                for definition in components:
                    ident=definition["content"]["id"]; prior=selected_components.get(ident)
                    _check(prior is None or prior["ref"]==definition["ref"] and prior["content"]==definition["content"],
                           "release.graph_multiple_versions")
                    selected_components[ident]=definition
            if d == "taxonomy" and rule["format"] == "ares.taxonomy/1.1.0":
                from .semantic_class import SOURCE_FORMAT
                source_contracts=[r["content"] for r in direct if r["content"].get("format")==SOURCE_FORMAT]
                _check(not source_contracts or (len(source_contracts)==1 and source_contracts[0]["source_id"]==source),"release.source")
                for definition in _taxonomy_module_dependencies(rule,direct,scope):
                    ident=definition["content"]["id"]
                    prior=selected_modules.get(ident)
                    _check(prior is None or prior["ref"]==definition["ref"] and prior["content"]==definition["content"],
                           "release.module_multiple_versions")
                    selected_modules[ident]=definition
            identity = (d, r["id"])
            _check(identity not in selected or selected[identity] == r, "release.multiple_versions")
            selected[identity] = r
            groups[_DOMAINS[d]][r["id"]] = rule
        visiting.remove(key)
        visited[key] = rec
        return rec
    for r in releases:
        _check(isinstance(r, dict) and r.get("kind") == "rule", "release.selection")
        visit(r)
    # Every retained new-format mapping must be supplied as an exact current
    # K01 release, including its previously used module dependencies. Legacy
    # baseline rules may still come from the operator's native admitted bundle.
    # Partial migration without closure cannot claim module provenance.
    for rule in groups["taxonomies"].values():
        if rule["format"] == "ares.taxonomy/1.1.0":
            _check(("taxonomy",rule["id"]) in selected, "release.module_mapping_not_selected")
    for rule in groups["normalizers"].values():
        if rule["format"]==CHAIN_RULE_FORMAT:
            _check(("normalization",rule["id"]) in selected,"release.chain_profile_not_selected")
    graph_present=False
    for rule in groups["parsers"].values():
        if rule["format"] == "ares.parser/1.1.0":
            graph_present=True
            _check(("parser",rule["id"]) in selected, "release.graph_parser_not_selected")
    native_rules={group:list(items.values()) for group,items in groups.items()}
    if graph_present:
        native_rules["parser_components"]=[r["content"] for _,r in sorted(selected_components.items())]
    if selected_modules:
        native_rules["module_definitions"]=[r["content"] for _,r in sorted(selected_modules.items())]
    rules = RuleSet.from_dict(native_rules)
    pin = bundles.admit(scope, source, rules, suite_digest, previous_id)
    # A publication can race a slow Rust gate. Leave any resulting F07 entry
    # inactive and without a K06 assembly receipt if the requested pins changed.
    for rec in visited.values():
        _current(registry_session, rec["ref"])
    return {"pin": pin, "rule_refs": list(selected.values()), "closure": [rec["ref"] for rec in visited.values()]}
