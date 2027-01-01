"""Source-specific sealed graph mapping, distinct from component authorship."""
from __future__ import annotations
from copy import deepcopy
from dataclasses import asdict
from .contracts import canonical_json,content_digest
from .domains.rules import parser_shape,ref,require,token,version
from .domains.parser_graph import GRAPH_FORMAT,GRAPH_CODEC,CAPTURE_SCHEMA,parser_graph_limits
from .engine_types import DomainDescriptor,ToolDescriptor
from .knowledge_registry import to_version_ref
from .knowledge_search import KnowledgeSearch
from .downstream_research import _Vault,_clean,_fref,_schema
from .research_material import MAX_OBSERVATION_BYTES
from .parser_component_research import (ComponentResearchDomain,_publish_parser_asset,_plain,
    _SLOT,_CHILD,_SAMPLE,_FLAG,_COUNT,_TARGET,_ERRORS)
from .parser_graph_knowledge import (graph_limits,limits_dict,component_records,direct_component_pins,
    graph_candidate_closure,graph_roots,unique_native)
from .parser_graph_controls import (CONTROLS_FORMAT,TEACHING_FORMAT,VALIDATOR,POLICY,freeze_graph_doc,
    disjoint_docs,evaluate_graph_family,run_graph_family,scan_policy,target_for)

TASK="research_parser_graph";REV="1.0.0"


def _descriptor(scope):
    status={"type":"string","enum":["unique_match","unknown_format","candidate_rejected","ambiguous_parser","parser_error"]}
    selectors={"target":_TARGET,"slot":_SLOT}
    specs=[
        ("inspect","read",{},{"observations":_COUNT,"children":_COUNT}),
        ("search","read",{"mode":{"type":"string","enum":["approved","keyword","children"]}},
         {"slots":{"type":"array","items":_CHILD,"maxItems":32,"uniqueItems":True},"complete":_FLAG}),
        ("read","read",{"slot":_CHILD,"target":{"type":"string","enum":["catalog","child"]}},
         {"found":_FLAG,"disclosed":_FLAG}),
        ("draft","draft_mutation",{"slot":_SLOT},{"slot":_SLOT,"drafted":_FLAG}),
        ("repair","draft_mutation",{"slot":_SLOT,"base":_SLOT},{"slot":_SLOT,"drafted":_FLAG}),
        ("preview","validate",{**selectors,"sample":_SAMPLE},{"status":status,"matches_teaching":_FLAG}),
        ("test","validate",selectors,{"passed":_FLAG,"positive":_FLAG,"negative":_FLAG,"boundary":_FLAG,
         "teaching_fit":_FLAG,"training_fit":_FLAG,"checks":_COUNT,"reuse_available":_FLAG}),
        ("stage","draft_mutation",{"slot":_SLOT},{"slot":_SLOT,"staged":_FLAG})]
    tools=[]
    for name,effect,args,out in specs:
        tid="parser.graph."+name;inp,output=_schema(tid+".input",args),_schema(tid+".output",out)
        pin=_fref(scope,"tool",{"id":tid,"version":REV,"effect":effect,"input":asdict(inp),"output":asdict(output)})
        tools.append(ToolDescriptor(tid,REV,"parser",effect,("owner","domain","worker"),(),"local","readback",pin,inp,output))
    return DomainDescriptor("parser",REV,_fref(scope,"descriptor",[t.definition_ref for t in tools]),
        _fref(scope,"instruction",{"profile":TASK,"format":GRAPH_FORMAT,"owner_limits":True,"publish":False}),
        _fref(scope,"validator",{"profile":TASK,"format":GRAPH_FORMAT,"controls":CONTROLS_FORMAT}),(TASK,),tuple(tools))


class GraphParserResearchDomain(ComponentResearchDomain):
    """Frozen source goal and exact authorized component/peer closure."""
    task_type=TASK;rule_format=GRAPH_FORMAT;asset_kind="rule";tool_prefix="parser.graph."
    validator_name=VALIDATOR;publication_policy=POLICY

    def __init__(self,session,*,rule_id,rule_version,source,purpose,limits,scan,training,controls,state_path,
                 child_refs=(),peer_refs=(),peer_component_refs=(),reuse_refs=(),model_catalog_refs=(),
                 synthetic_authorized=False,catalog_snapshot=None,expected_head=None):
        require(session.domain=="parser" and token(rule_id) and version(rule_version) and token(source)
                and _plain(purpose,512) and type(synthetic_authorized) is bool,"parser.graph.research_owner")
        self._session,self.scope=session,session.scope;self.rule_id,self.version=rule_id,rule_version
        self._target={"id":rule_id,"version":rule_version,"source":source,"capture_schema":CAPTURE_SCHEMA}
        self._purpose,self._limits,self._scan=purpose,graph_limits(limits),scan_policy(scan)
        self._controls_doc=freeze_graph_doc(controls,scope=self.scope,target=self._target)
        self._teaching_doc=freeze_graph_doc(training,scope=self.scope,target=self._target,teaching=True)
        require(self._controls_doc["scan_policy"]==self._teaching_doc["scan_policy"]==self._scan,"parser.graph.research_scan")
        disjoint_docs(self._teaching_doc,self._controls_doc)
        require(any(r["expected"]["outcome"]=="unique_match" for r in self._teaching_doc["cases"]),"parser.graph.research_training")
        self._teaching,self._controls=self._teaching_doc["cases"],self._controls_doc["cases"]
        self._children,self._peers,self._historical,self._reuse,self._export=map(lambda rs:_clean(list(rs)),
            (child_refs,peer_refs,peer_component_refs,reuse_refs,model_catalog_refs))
        for rs in (self._children,self._peers,self._historical,self._reuse,self._export):
            require(len({content_digest(r) for r in rs})==len(rs),"parser.graph.research_duplicate")
            rs.sort(key=lambda r:(r["id"],r["version"],r["digest"]))
        require(len(self._reuse)<=8 and len(self._peers)+1<=self._scan["max_candidates"]
                and all(r in self._children+self._reuse for r in self._export)
                and (synthetic_authorized or not self._export),"parser.graph.research_reuse")
        self._allow=synthetic_authorized;latest=session.snapshot();self._through=latest if catalog_snapshot is None else catalog_snapshot
        require(type(self._through) is int and 0<=self._through<=latest,"parser.graph.research_snapshot")
        self._search=KnowledgeSearch(session);self._expected_head=_clean(expected_head)
        self._records=self._read_records();self._peer_records=self._read_peers()
        for p in self._reuse:self._read_release(p)
        if self._expected_head is not None:
            old=self._read_rule(self._expected_head,current=False)
            require(old["content"]["id"]==rule_id and tuple(map(int,old["content"]["version"].split(".")))<tuple(map(int,rule_version.split("."))),
                    "parser.graph.research_base")
        historical_used=set();prior=[] if self._expected_head is None else [self._read_rule(self._expected_head,current=False)]
        for record in self._peer_records+prior:
            body=record["content"]
            if body["format"]==GRAPH_FORMAT:
                historical_used.update(content_digest(ref(c)) for c in graph_candidate_closure(body,self._records,
                    limits=parser_graph_limits(body),scope=self.scope))
        require(all(content_digest(ref(r["content"])) in historical_used for r in self._records if r["ref"] in self._historical),
                "parser.graph.research_unused_historical")
        require(len(self._input_pins())+3<=32,"parser.graph.research_inputs")
        if self._allow:require(len(canonical_json(self._inspect_material()))<=MAX_OBSERVATION_BYTES,"parser.graph.research_material_size")
        self.descriptor=_descriptor(self.scope);self._tool={t.tool_id:t for t in self.descriptor.tools};_Vault.prepare(state_path)
        cd,td=content_digest(self._controls_doc),content_digest(self._teaching_doc)
        self._control_ref=session.record_evidence("graph-controls."+cd,kind="controls",content=self._controls_doc,operation_id="freeze-graph."+cd)
        self._teaching_ref=session.record_evidence("graph-teaching."+td,kind="research",content=self._teaching_doc,operation_id="freeze-graph-teaching."+td)
        self._boundary=_fref(self.scope,"parser_graph_policy",{"target":self._target,
            "purpose_digest":content_digest(purpose),"execution_limits":limits_dict(self._limits),"scan":self._scan,
            "children":self._children,"peers":self._peers,"historical":self._historical,"reuse":self._reuse,
            "disclosure":self._export,"synthetic":self._allow,"through":self._through,"expected_head":self._expected_head})
        self._vault=_Vault(state_path,content_digest({"controls":self._control_ref,"teaching":self._teaching_ref,"boundary":self._boundary}))

    def _input_pins(self):
        refs=[*self._children,*self._peers,*self._historical,*self._reuse]
        if self._expected_head is not None:refs.append(self._expected_head)
        return list({content_digest(r):r for r in refs}.values())

    @property
    def task_inputs(self):
        return [to_version_ref(r,published=True) for r in self._input_pins()]+[
            _fref(self.scope,"example_suite",self._control_ref),_fref(self.scope,"graph_teaching",self._teaching_ref),deepcopy(self._boundary)]

    def _component_record(self,pin,*,current):
        return ComponentResearchDomain._read_release(self,pin,current=current)

    def _read_child_release(self,pin):
        require(pin in self._children,"parser.graph.research_scope")
        return self._component_record(pin,current=True)

    def _read_records(self):
        result=[]
        for pin in self._children:result.append(self._component_record(pin,current=True))
        for pin in self._historical:
            if pin not in self._children:result.append(self._component_record(pin,current=False))
        component_records(self._session,self._children,limits=self._limits,current=True)
        return result

    def _read_rule(self,pin,*,current=True):
        require(type(pin) is dict and pin.get("scope")==self.scope and pin.get("domain")=="parser"
                and pin.get("kind")=="rule","parser.graph.research_scope")
        record=self._session.read(pin);rule=record["content"];parser_shape(rule)
        require(record["ref"]==pin and 0<record["ordinal"]<=self._through and target_for(rule)["source"]==self._target["source"]
                and (rule["id"],rule["version"])==(pin["id"],pin["version"])
                and (not current or self._session.head("rule",pin["id"])==pin),"parser.graph.research_rule")
        gate=self._session.release_receipt(pin)
        expected=(VALIDATOR,POLICY) if rule["format"]==GRAPH_FORMAT else ("parser.exact.v1","parser.owner.frozen.v1")
        require(gate["passed"] is True and (gate["validator"],gate["policy"])==expected and all(gate["checks"].values()),"parser.graph.research_release_gate")
        if rule["format"]==GRAPH_FORMAT:
            require(record["dependencies"]==direct_component_pins(graph_roots(rule),self._records,self.scope),"parser.graph.research_edges")
            graph_candidate_closure(rule,self._records,limits=parser_graph_limits(rule),scope=self.scope)
        else:require(not record["dependencies"],"parser.graph.research_edges")
        return record

    def _read_release(self,pin,*,current=True):
        record=self._read_rule(pin,current=current);require(record["content"]["format"]==GRAPH_FORMAT,"parser.graph.research_format")
        graph_candidate_closure(record["content"],self._child_records(),limits=parser_graph_limits(record["content"]),scope=self.scope)
        return record

    def _read_peers(self):
        out=[self._read_rule(p) for p in self._peers]
        require(all(p["ref"]["id"]!=self.rule_id for p in out),"parser.graph.research_peer_identity")
        return out

    def _authorized(self):
        require(self._read_records()==self._records and self._read_peers()==self._peer_records,"parser.graph.research_changed")
        for pin in self._reuse:self._read_release(pin)
        if self._expected_head is not None:self._read_rule(self._expected_head,current=False)
        require(self._session.read_evidence(self._control_ref)["content"]==self._controls_doc
                and self._session.read_evidence(self._teaching_ref)["content"]==self._teaching_doc,"parser.graph.research_changed")

    def _inspect_material(self):
        return {"purpose":self._purpose,"target":self._target,"format":GRAPH_FORMAT,"training":self._teaching,
                "execution_limits":limits_dict(self._limits),"scan_policy":self._scan,"peer_count":len(self._peers),
                "codecs":["component","json","csv","kv","cef"],"unmapped":"allow"}

    def proposal_context(self,task_id):
        if task_id is not None:self._task(task_id)
        self._authorized()
        return {"domain":self.owner,"rule_id":self.rule_id,"version":self.version,"source":self._target["source"],
                "capture_schema":CAPTURE_SCHEMA,"upstream":None,"rule_format":GRAPH_FORMAT,"graph_limits":limits_dict(self._limits),
                "component_refs":unique_native([ref(r["content"]) for r in self._child_records() if r["ref"] in self._export])}

    def _candidate(self,native,*,reuse=False):
        parser_shape(native)
        require(native["format"]==GRAPH_FORMAT and native["codec"]==GRAPH_CODEC and native["source"]==self._target["source"]
                and native["capture_schema"]==CAPTURE_SCHEMA and parser_graph_limits(native)==self._limits
                and native["max_bytes"]==self._limits.max_input_bytes,"parser.graph.research_format")
        if not reuse:require(target_for(native)==self._target,"parser.graph.research_identity")
        graph_candidate_closure(native,self._child_records(),limits=self._limits,scope=self.scope)
        return _clean(native)

    def _dependencies(self,native):
        return direct_component_pins(graph_roots(native),self._child_records(),self.scope)

    def _peer_rules(self):return [p["content"] for p in self._peer_records]

    def _report(self,native,*,reuse=False):
        try:
            native=self._candidate(native,reuse=reuse);args=dict(peers=self._peer_rules(),records=self._records,scope=self.scope)
            flags=evaluate_graph_family(native,self._controls_doc,**args)["checks"]
            teaching=evaluate_graph_family(native,self._teaching_doc,teaching=True,**args)["passed"]
        except _ERRORS:flags=dict.fromkeys(("positive","negative","boundary"),False);teaching=False
        return {"passed":all(flags.values()) and teaching,**flags,"teaching_fit":teaching,"training_fit":teaching,"checks":len(self._controls)}

    def _preview(self,native,teaching,*,reuse):
        actual=run_graph_family(native,teaching["raw"],peers=self._peer_rules(),records=self._records,scope=self.scope,policy=self._scan)
        projection={k:actual[k] for k in ("outcome","captures","residual")}
        if actual["outcome"]=="unique_match" and actual["parser"]!=ref(native):
            projection={"outcome":"unique_match","captures":None,"residual":"","different_rule":True}
        if teaching["expected"]["outcome"]=="candidate_rejected" and actual["outcome"] in ("unique_match","unknown_format"):
            own=run_graph_family(native,teaching["raw"],records=self._records,scope=self.scope,policy=self._scan)
            if own["outcome"]=="unknown_format":projection={"outcome":"candidate_rejected","captures":None,"residual":own["residual"]}
        return projection,{"diagnostics":actual["diagnostics"],"candidate_traces":[tr for tr in actual["candidate_traces"]
            if tr["parser"]==ref(native)],"observed_outcome":actual["outcome"]}


def publish_graph_terminal(state,domain,writer,publisher,task_id,*,authorize,expected_head=None):
    require(type(domain) is GraphParserResearchDomain,"parser.graph.publish_scope")
    return _publish_parser_asset(state,domain,writer,publisher,task_id,authorize=authorize,expected_head=expected_head)
