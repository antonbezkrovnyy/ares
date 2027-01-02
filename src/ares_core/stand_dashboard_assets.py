"""Static local dashboard assets. No CDN, remote fonts, inline scripts or mock state."""
HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>ARES · Stand observer</title><link rel="stylesheet" href="/dashboard.css"><script src="/dashboard.js" defer></script></head>
<body><header class="top"><div class="brand"><span class="mark" aria-hidden="true">A</span><div><strong>ARES</strong><small>STAND OBSERVER</small></div></div><div class="top-right"><span class="badge">OWNER LOCAL · READ ONLY</span><button id="refresh" type="button">Refresh</button></div></header>
<main><section class="hero"><div><p class="eyebrow">OPERATIONS / LOCAL STAND</p><h1>Pipeline &amp; research</h1><p class="sub" id="identity">Waiting for an authorized local snapshot.</p></div><div id="status" role="status" class="status pending">Awaiting access</div></section>
<div id="notice" role="status" class="notice">Open the private owner-local URL printed by the dashboard command. No data is loaded until access is verified.</div>
<div id="results-content" hidden><div id="results-note" class="notice" role="status"></div>
<section class="panel"><div class="panel-head"><h2>Research results &amp; knowledge</h2><span class="tag">OWNER RESULTS · NOT RULE CONTENT</span></div><p class="hint">Published K01 heads are not automatically active runtime rules. Provisional parser overlays are lexical only.</p><div id="knowledge-results"></div><div id="overlay-results"></div></section>
<section class="panel"><div class="panel-head"><h2>Live queue &amp; learned candidates</h2><span class="tag">RECORDED OBSERVATION HANDOFFS</span></div><div id="queue-results"></div><div id="queue-tools"></div><div id="owner-tasks"></div><div id="owner-feedback"></div><div id="review-results"></div><div id="pg-agent-traces"></div></section>
<section class="grid split"><article class="panel"><div class="panel-head"><h2>Provider calls &amp; last errors</h2><span class="tag">ACTUAL F04 LEDGER</span></div><div id="call-results"></div></article><article class="panel"><div class="panel-head"><h2>Normalization → Taxonomy progress</h2><span class="tag">INDEPENDENT CONTROLS</span></div><div id="semantic-results"></div></article></section>
</div><div id="content" hidden>
<section aria-labelledby="overview-title"><h2 id="overview-title" class="visually-hidden">Overview</h2><div class="kpis" id="kpis"></div></section>
<section class="grid split"><article class="panel"><div class="panel-head"><h2>Runtime outcomes</h2><span class="tag">LATEST OBSERVATION STATE</span></div><p class="hint">Observed terminal and pending outcomes, not inferred per-stage throughput.</p><div id="outcomes"></div></article>
<article class="panel"><div class="panel-head"><h2>Agent work</h2><span class="tag">SCOPED CONTROL STATE</span></div><p class="hint">All F02 tasks in the installation / tenant / environment. No model request is initiated by this dashboard.</p><div id="agents"></div></article></section>
<section class="grid split"><article class="panel"><div class="panel-head"><h2>Unknowns &amp; other failures</h2><span class="tag">RETAINED METADATA ONLY</span></div><div id="failures"></div></article>
<article class="panel"><div class="panel-head"><h2>Runtime → research feedback</h2><span class="tag">DURABLE K06 RECEIPTS</span></div><div id="feedback-summary"></div><div id="feedback"></div></article></section>
<section class="panel"><div class="panel-head"><h2>Recent observations</h2><span class="tag">SOURCE SCOPED</span></div><div id="observations"></div></section>
<section class="panel"><div class="panel-head"><h2>Recent agent tasks</h2><span class="tag">TASK / CHECKPOINT</span></div><p class="hint">Checkpoint call counters describe the latest recorded checkpoint of each task, not all-time costs or actual provider calls.</p><div id="tasks"></div></section>
<section class="grid split"><article class="panel"><div class="panel-head"><h2>Active knowledge</h2><span class="tag">EXACT BUNDLE PINS</span></div><div id="bundle"></div><div id="versions"></div></article>
<article class="panel"><div class="panel-head"><h2>Observed health</h2><span class="tag">NOT A LIVE SERVICE PROBE</span></div><p class="hint">Observed executable and admitted metadata are distinct from service liveness/readiness.</p><div id="services"></div></article></section>
<section class="grid split"><article class="panel"><div class="panel-head"><h2>Storage &amp; delivery</h2><span class="tag">DURABLE RECEIPTS</span></div><div id="storage"></div><div id="delivery"></div></article>
<article class="panel"><div class="panel-head"><h2>Model &amp; tool accounting</h2><span class="tag">CONFIRMED VS RESERVED</span></div><div id="models"></div><div id="steps"></div></article></section>
</div><footer>ARES V2 · Owner-local read-only snapshot. No raw event content, prompts, credentials, private tool feedback or hidden traces are displayed. No control action or external probe is performed.</footer></main></body></html>"""

CSS = """
:root {color-scheme:light;--ink:#172438;--muted:#52647a;--line:#dfe6ed;--paper:#f3f6f9;--panel:#fff;--nav:#10233b;--teal:#007c7b;--blue:#245f9a;--amber:#9a5812;--rose:#9b3348;--radius:14px;font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;line-height:1.5;font-size:14px;}
*{box-sizing:border-box} body{margin:0;background:var(--paper);color:var(--ink)}button{font:inherit}button:focus-visible{outline:3px solid #7ed0d0;outline-offset:3px}.top{background:var(--nav);color:white;display:flex;justify-content:space-between;align-items:center;padding:14px clamp(18px,5vw,70px);gap:12px}.brand{display:flex;align-items:center;gap:12px}.brand strong{font-size:19px;letter-spacing:.14em;display:block;line-height:1.2}.brand small{color:#bbccdf;font-size:10px;letter-spacing:.14em;font-weight:700}.mark{border:1px solid #6bbbbb;color:#75dddd;background:#153a4b;border-radius:10px;font-weight:800;font-size:24px;width:41px;height:41px;display:grid;place-items:center}.top-right{display:flex;align-items:center;gap:13px}.badge{font-size:11px;letter-spacing:.06em;color:#b7d8df;font-weight:700}.top button{border:1px solid #617b98;border-radius:8px;color:white;background:#1c3855;padding:8px 14px;cursor:pointer}.top button:hover{background:#2a4d6c}.top button:disabled{opacity:.6;cursor:wait}
main{max-width:1560px;margin:auto;padding:28px clamp(16px,4vw,60px)}.hero{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:18px}.eyebrow{font-size:11px;letter-spacing:.13em;color:var(--teal);font-weight:800;margin:0 0 5px}h1{font-size:clamp(27px,3.3vw,39px);letter-spacing:-.045em;line-height:1.14;margin:0 0 5px}.sub{color:var(--muted);margin:0;overflow-wrap:anywhere}.status{border-radius:999px;white-space:normal;padding:7px 13px;font-size:12px;line-height:1.3;font-weight:700;border:1px solid #c6d1dc;color:var(--muted);background:#fff}.status.good{color:#006764;border-color:#b6dbd9;background:#e9f7f5}.status.warn{color:#8a4d0b;border-color:#ebcfad;background:#fff5e8}.notice{border:1px solid #cce0eb;background:#edf6fa;padding:13px 16px;border-radius:10px;color:#2a526c;margin:0 0 20px}.notice.warning{border-color:#eccda6;background:#fff5e8;color:#815022}.notice[hidden],[hidden]{display:none!important}
.kpis{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:12px;margin-bottom:20px}.kpi,.panel{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);box-shadow:0 2px 6px rgba(22,40,63,.035)}.kpi{padding:15px;min-height:115px}.kpi .label{font-size:12px;color:var(--muted);font-weight:650}.kpi .value{font-size:clamp(23px,3vw,32px);font-variant-numeric:tabular-nums;font-weight:760;letter-spacing:-.04em;line-height:1.2;margin:7px 0 4px;overflow-wrap:anywhere}.kpi .caption{font-size:11px;color:var(--muted);line-height:1.4}.kpi.risk .value{color:var(--amber)}.kpi.ok .value{color:var(--teal)}
.grid{display:grid;gap:16px;margin-bottom:16px}.grid.split{grid-template-columns:repeat(2,minmax(0,1fr))}.panel{padding:18px;min-width:0;margin-bottom:16px}.grid .panel{margin:0}.panel-head{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:8px}.panel h2{font-size:18px;line-height:1.3;letter-spacing:-.02em;margin:0}.tag{font-size:9px;letter-spacing:.09em;font-weight:750;color:#627487;background:#edf2f7;padding:5px 8px;border-radius:5px;white-space:nowrap}.hint{font-size:12px;color:var(--muted);margin:4px 0 14px}.panel h3{font-size:13px;margin:17px 0 7px;color:#304b63}.empty{color:var(--muted);padding:12px 0;font-size:13px}
.bar-row{display:grid;grid-template-columns:minmax(126px,1fr) minmax(65px,2fr) 48px;align-items:center;gap:14px;padding:6px 0;font-size:12px}.bar-row .label{overflow-wrap:anywhere}.count{text-align:right;font-variant-numeric:tabular-nums;font-weight:720}meter{width:100%;height:7px;appearance:none}meter::-webkit-meter-bar{background:#e7edf2;border:0;border-radius:8px}meter::-webkit-meter-optimum-value,meter::-webkit-meter-suboptimum-value,meter::-webkit-meter-even-less-good-value{background:#3b89aa;border-radius:8px}meter.good::-webkit-meter-optimum-value{background:#008782}meter.warn::-webkit-meter-optimum-value{background:#d39341}
.metrics{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin:10px 0}.metric{border:1px solid var(--line);border-radius:8px;padding:9px 11px;min-width:0;background:#fafcfd}.metric .label{display:block;font-size:11px;color:var(--muted)}.metric .value{display:block;font-size:17px;font-weight:690;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}.metric .small{font-size:12px;font-weight:580}.table-wrap{overflow:auto;max-height:490px;scrollbar-width:thin;border:1px solid var(--line);border-radius:9px;margin:10px 0 6px}.table-wrap table{border-collapse:collapse;width:100%;font-size:12px;text-align:left;white-space:normal}.table-wrap th{position:sticky;top:0;background:#f2f6f8;font-weight:700;color:#425c70;padding:9px 10px;z-index:1;text-align:left;border-bottom:1px solid var(--line)}.table-wrap td{padding:9px 10px;vertical-align:top;font-variant-numeric:tabular-nums;border-top:1px solid #edf1f4;overflow-wrap:anywhere}.table-wrap tbody tr:hover{background:#f7fafb}.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:11px;color:#375d76;word-break:break-all}.pill{display:inline-block;border-radius:6px;padding:3px 6px;font-size:11px;font-weight:700;background:#eef2f7;color:#52657c;line-height:1.25;overflow-wrap:anywhere}.pill.good{background:#e5f4f1;color:#006c65}.pill.warn{background:#fff2dc;color:#975611}.pill.bad{background:#fbe9eb;color:#922c3f}
.meta-line{display:flex;justify-content:space-between;gap:12px;border-bottom:1px solid #edf2f5;padding:7px 0;font-size:12px}.meta-line>span:first-child{color:var(--muted);flex:1}.meta-line>span:last-child{text-align:right;overflow-wrap:anywhere;font-weight:650;min-width:0}.muted{color:var(--muted)}.stale .panel,.stale .kpi{opacity:.75}footer{font-size:11px;color:#617589;padding:10px 0 18px;border-top:1px solid var(--line);margin:22px 0 0}.visually-hidden{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
@media(max-width:1050px){.kpis{grid-template-columns:repeat(3,minmax(0,1fr))}.grid.split{grid-template-columns:1fr}}@media(max-width:600px){.top{padding:13px 16px}.hero{align-items:flex-start;flex-direction:column}.badge{display:none}.kpis{grid-template-columns:repeat(2,minmax(0,1fr))}.panel{padding:13px}.bar-row{grid-template-columns:minmax(100px,1fr) 75px 38px;gap:7px}}
"""

JS = r"""
"use strict";
const $ = id => document.getElementById(id);
const cell = (value,cls) => {const e=document.createElement("span");if(cls)e.className=cls;e.textContent=value===null||value===undefined?"—":String(value);return e;};
const elem = (tag,cls,text) => {const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=String(text);return e;};
const empty = id => {const e=$(id);e.replaceChildren();return e;};
const text = (id,value) => {$(id).textContent=String(value);};
const n = x => Number.isSafeInteger(x)&&x>=0?x:null;
const fmt = x => x===null||x===undefined?"—":typeof x==="number"?x.toLocaleString():String(x);
const bytes = x => {if(n(x)===null)return "—";if(x<1024)return fmt(x)+" B";if(x<1048576)return (x/1024).toFixed(1)+" KiB";return (x/1048576).toFixed(1)+" MiB";};
const time = x => {if(n(x)===null)return "—";const d=new Date(x*1000);return Number.isFinite(d.getTime())?d.toISOString().replace("T"," ").replace(".000Z"," UTC"):"—";};
const label = x => x===null||x===undefined?"—":String(x).replaceAll("_"," ");
const entries = x => x&&typeof x==="object"&&!Array.isArray(x)?Object.entries(x):[];
function total(o){return entries(o).reduce((s,[,v])=>s+(n(v)??0),0);}
function short(v){return typeof v==="string"&&v.length>16?v.slice(0,8)+"…"+v.slice(-4):v??"—";}
function mono(v){const e=cell(short(v),"mono");if(typeof v==="string")e.title=v;return e;}
function pill(v){
  const s=String(v??"unavailable");
  const good=["complete","SUCCEEDED","resolved","confirmed","settled","matching","matches_config","local_metadata_consistent"];
  const bad=["FAILED","REJECTED","runtime_failure","parser_error","normalization_error","taxonomy_error","ambiguous_parser","binary_mismatch"];
  const warn=["unknown_format","awaiting_plan","open","BLOCKED","WAIT_INPUT","WAIT_DEPENDENCY","WAIT_RESOURCE","WAIT_RETRY","unknown","pending"];
  return cell(label(s),"pill"+(good.includes(s)?" good":bad.includes(s)?" bad":warn.includes(s)?" warn":""));
}
function unavailable(target,reason){target.append(elem("p","empty","Unavailable"+(reason?": "+label(reason):"")));}
function metric(target,name,value,small=false){const e=elem("div","metric");e.append(elem("span","label",name),elem("span",small?"value small":"value",fmt(value)));target.append(e);}
function kpi(target,name,value,caption,cls=""){const e=elem("article","kpi "+cls);e.append(elem("div","label",name),elem("div","value",fmt(value)),elem("div","caption",caption));target.append(e);}
function meta(target,k,v){const e=elem("div","meta-line");e.append(cell(k),v instanceof Node?v:cell(v));target.append(e);}
function heading(target,v){target.append(elem("h3",null,v));}
function table(target,heads,rows,detail){
  if(detail&&detail.available!==true){unavailable(target,detail.reason);return;}
  if(!Array.isArray(rows)||rows.length===0){target.append(elem("p","empty","No recorded rows."));return;}
  const wrap=elem("div","table-wrap"), t=elem("table"), h=elem("thead"), hr=elem("tr"), b=elem("tbody");
  for(const col of heads)hr.append(elem("th",null,col));h.append(hr);t.append(h);
  for(const row of rows){const tr=elem("tr");for(const value of row){const td=elem("td");td.append(value instanceof Node?value:cell(value));tr.append(td);}b.append(tr);}
  t.append(b);wrap.append(t);target.append(wrap);
  if(detail&&detail.more===true)target.append(elem("p","hint","Showing "+rows.length+" most recent/ordered rows; more are recorded."));
}
function metricGrid(target,pairs){const g=elem("div","metrics");for(const [k,v,s] of pairs)metric(g,k,v,s);target.append(g);}
function outcomes(target,buckets,tot){
  for(const [k,v] of entries(buckets)){
    if(n(v)===null||v===0&&k==="other")continue;
    const r=elem("div","bar-row"), m=elem("meter",k==="complete"?"good":k==="unknown_format"?"warn":"");
    m.min=0;m.max=Math.max(1,tot);m.value=Math.min(v,m.max);m.setAttribute("aria-label",label(k)+" "+fmt(v));
    r.append(elem("span","label",label(k)),m,elem("span","count",fmt(v)));target.append(r);
  }
}
function rows(d){return d&&d.available===true&&Array.isArray(d.rows)?d.rows:[];}
let token=null,busy=false,last=null,lastResults=null;
function getToken(){
  const fragment=location.hash.slice(1);
  try{
    if(/^[A-Za-z0-9_-]{43}$/.test(fragment)){sessionStorage.setItem("ares-dashboard-access",fragment);token=fragment;}
    else token=sessionStorage.getItem("ares-dashboard-access");
    if(location.hash)history.replaceState(null,"",location.pathname);
  }catch(_){token=/^[A-Za-z0-9_-]{43}$/.test(fragment)?fragment:null;}
  if(!/^[A-Za-z0-9_-]{43}$/.test(token??""))token=null;
}
function proofFlag(value){return value===true?"Passed":value===false?"Not proved":"—";}
function renderOwnerResults(d){
  const k=empty("knowledge-results"),o=empty("overlay-results"),q=empty("queue-results"),qt=empty("queue-tools"),c=empty("call-results"),sm=empty("semantic-results"),k01=d?.knowledge;
  const tasks=empty("owner-tasks"),feedback=empty("owner-feedback"),review=empty("review-results"),traces=empty("pg-agent-traces");
  if(k01?.available){
    for(const domain of ["parser","normalization","taxonomy"]){
      const g=k01.groups?.[domain];
      heading(k,label(domain)+" · "+fmt(g?.total)+" published heads / "+fmt(g?.unpublished_candidates)+" unpublished candidates");
      table(k,["Rule ID","Version","Native digest","K01 gate","Dependencies"],rows(g).map(x=>[x.id,x.version,mono(x.native_digest),proofFlag(x.gate_passed)+" / "+fmt(x.gate_checks),fmt(x.dependency_count)]),g);
    }
  }else if(k01?.reason==="postgres_k01_results_required"){
    unavailable(k,"Authoritative K01 is PostgreSQL. Read it with the private owner command: stand-k01.py research INSTALLATION results. No SQLite K01 fallback.");
  }else unavailable(k,k01?.reason??"metadata_unavailable");
  const overlay=d?.overlay;
  heading(o,"Active parser preview overlay");
  if(overlay?.available){
    meta(o,"Overlay ID",mono(overlay.overlay_id));meta(o,"Authority",overlay.includes_provisional?"Includes provisional lexical rules":"Parser preview only");
    table(o,["Parser rule","Version","Codec","Authority","Native digest"],rows(overlay).map(x=>[x.id,x.version,label(x.codec),label(x.authority),mono(x.digest)]),overlay);
  }else unavailable(o,overlay?.reason??"not_provisioned");
  const queue=d?.queue;
  if(queue?.available&&queue.configured){
    metricGrid(q,[["Queued",queue.job_states?.queued],["Claimed",queue.job_states?.claimed],["Staged",queue.job_states?.staged],["Reused lexical",queue.job_states?.reused_lexical],["Needs reconciliation",queue.job_states?.needs_reconcile],["Provisional published",queue.publication_states?.provisional_published]]);
    table(q,["Observation","Job / reason","Task","Candidate / rule","Publication","Provider handoffs / settled"],(queue.recent??[]).map(x=>{const ca=x.candidate??{},rc=x.recheck??{},r=ca.rule??rc.rule??{};return [mono(x.observation_id),label(x.state)+" / "+label(rc.reason??x.reason),mono(ca.task_id),label(ca.state??rc.state)+(r.id?" · "+r.id+" v"+r.version:""),label(x.publication?.state),fmt(rc.provider_handoffs??ca.trace?.possible_handoffs)+" / "+fmt(ca.trace?.settled_calls)];}));
    heading(qt,"Verified tool summaries");
    const tools=(queue.recent??[]).flatMap(x=>(x.candidate?.tool_trace??[]).map(t=>[mono(x.candidate.task_id),t.tool,pill(t.status),label(t.reason),t.feedback?label(t.feedback.category)+(t.feedback.blocking?" / blocking":""):"—"])).slice(0,100);
    table(qt,["Task","Tool","Outcome","Reason code","Feedback category"],tools);
  }else unavailable(q,queue?.reason??"not_provisioned");
  if(d?.tasks){heading(tasks,"Authoritative PostgreSQL tasks");table(tasks,["Task","Owner / kind","State","Reason","Updated"],rows(d.tasks).map(x=>[mono(x.task_id),label(x.owner_domain)+" / "+label(x.kind),pill(x.state),label(x.reason),x.updated_at]),d.tasks);}
  if(d?.feedback){heading(feedback,"Authoritative PostgreSQL feedback");table(feedback,["Observation","Owner","Outcome","Task","State"],rows(d.feedback).map(x=>[mono(x.observation_id),label(x.owner_domain),pill(x.outcome),mono(x.task_id),label(x.state)]),d.feedback);}
  if(d?.trace_events){heading(traces,"Authoritative agent trace");traces.append(elem("p","hint","Bounded latest task windows; missing events are not inferred."));table(traces,["Task","Step","Kind / action","Tool","State / status","Reason / feedback"],rows(d.trace_events).map(x=>[mono(x.task_id),fmt(x.sequence),label(x.kind)+" / "+label(x.action),label(x.tool),label(x.state)+" / "+label(x.status),label(x.reason)+(x.feedback?" / "+label(x.feedback)+(x.blocking?" / blocking":""):"")]),d.trace_events);}
  if(d?.review){heading(review,"Independent evidence and review");if(d.review.available)metricGrid(review,[["Observed matches",d.review.observed],["Distinct samples",d.review.distinct_samples],["Review requests",d.review.review_requests],["Review model agreed",d.review.agreed],["Review model disagreed",d.review.disagreed],["Insufficient evidence",d.review.insufficient],["Review needs reconcile",d.review.needs_reconcile]]);else unavailable(review,"not_provisioned");review.append(elem("p","hint","Observed matches and reviewer model verdicts are not independently validated semantic controls."));}
  table(c,["Task / call","Observed at","State","Settled input / output","Handoff receipt","Failure phase / category"],rows(d?.calls).map(x=>[
    mono(x.task_id+" / "+x.call_id),x.created_at,pill(x.state),fmt(x.settled_input_tokens)+" / "+fmt(x.settled_output_tokens),x.possible_handoff_receipt===true?"Possible handoff recorded":x.possible_handoff_receipt===false?"No receipt":"Unavailable",
    x.transport_observation?label(x.transport_observation.stage)+" / "+label(x.transport_observation.category)+(x.transport_observation.status_class?" / "+x.transport_observation.status_class:""):label(x.reason)]),d?.calls);
  if(d?.semantic?.available!==true)unavailable(sm,d?.semantic?.reason??"metadata_unavailable");
  else for(const name of ["normalization","taxonomy","chain"]){
    const g=d.semantic.groups?.[name];heading(sm,label(name));
    if(!g){unavailable(sm,"metadata_unavailable");continue;}
    table(sm,["Case / task","State","Validation / blind","Draft / native parity","Published release","Reason"],rows(g).map(x=>[mono(x.case_id+(x.task_id?" / "+x.task_id:"")),pill(x.state),proofFlag(x.validation_passed)+" / "+proofFlag(x.blind_passed),x.candidate_digest?short(x.candidate_digest)+" · "+(x.native_preview_executed===false?"Preview not executed":proofFlag(x.native_parity))+(x.draft_applicable===true?" / applicable":"")+(x.matches_owner_catalog===false?" / catalog mismatch":""):"—",x.release?x.release.id+" v"+x.release.version:"—",label(x.reason)]),g);
    const tools=rows(g).flatMap(x=>(x.tool_trace??[]).map(t=>[mono(x.task_id),t.tool,pill(t.status),label(t.reason)])).slice(0,50);
    if(tools.length)table(sm,["Task","Tool","Outcome","Reason"],tools);
  }
  sm.append(elem("p","hint","Owner evidence only. A provisional parser, blocked candidate or uncertain external call does not prove a semantic release or completed replay."));
}
function renderPGRuntime(s){
  const r=s.runtime,b=s.bundle,d=s.dashboard_details??{},latest=r.latest_outcomes??{};
  text("identity","Source: "+s.source+" · PostgreSQL control authority · Local F07 runtime");
  const k=empty("kpis"),failed=total(latest)-(n(latest.complete)??0)-(n(latest.received)??0);
  const life=n(r.retirement?.accepted_lifetime);
  kpi(k,"Accepted observations",life??r.accepted_observations,life===null?"Durable current observations":"Lifetime, including retired");
  kpi(k,"Complete",latest.complete,"Actual current runtime outcome","ok");
  kpi(k,"Non-complete",Math.max(0,failed),"Latest failures / unknowns","risk");
  kpi(k,"Agent tasks",null,"See authoritative PG results above");
  kpi(k,"Retained buffer",bytes(r.buffer.physically_retained_bytes),fmt(r.buffer.physically_retained_count)+" observations");
  kpi(k,"Model calls",null,"See authoritative PG ledger above");
  outcomes(empty("outcomes"),latest,r.accepted_observations??0);
  const obHeads=["Observation","Received","Outcome","Attempt","Retention","Bytes","Bundle"];
  const obRows=arr=>arr.map(x=>[mono(x.observation_id),time(x.received_at_epoch),pill(x.outcome),fmt(x.active_attempt),label(x.availability),bytes(x.size_bytes),mono(x.bundle_id)]);
  table(empty("observations"),obHeads,obRows(rows(d.recent_observations)),d.recent_observations);
  table(empty("failures"),obHeads,obRows(rows(d.recent_noncomplete)),d.recent_noncomplete);
  for(const id of ["feedback-summary","feedback","tasks","models","steps","delivery"])unavailable(empty(id),"PostgreSQL authority: see fresh owner results above; local control totals are not inferred.");
  const previews=empty("agents"),parser=d.parser_preview,chain=d.pg_chain_preview;
  heading(previews,"Local Rust parser preview");
  if(parser?.configured===true){
    meta(previews,"Overlay",mono(parser.overlay_id));meta(previews,"Authority",parser.provisional?"Includes provisional lexical rules":"Parser only");
    outcomes(previews,parser.hot_attempts_by_state,total(parser.hot_attempts_by_state));
  }else unavailable(previews,parser?.reason??"not_provisioned");
  heading(previews,"Local provisional normalization / taxonomy preview");
  if(chain?.configured===true&&chain.provisional===true&&chain.normalization_authority===false&&chain.taxonomy_authority===false&&chain.semantic_ground_truth_verified===false){
    meta(previews,"Cache",mono(chain.cache_digest));meta(previews,"Generation",fmt(chain.generation));
    meta(previews,"Parser overlay",mono(chain.parser_overlay_id));meta(previews,"Chains",fmt(chain.chain_count));
    const states={};for(const k of ["pending","baseline_mismatch","not_retained","parser_nonmatch","no_chain_for_parser","provisional_normalization_error","provisional_normalized","provisional_taxonomy_error","provisional_classified","preview_failed","not_evaluated"]){
      if(n(chain.hot_attempts_by_state?.[k])!==null)states[k]=chain.hot_attempts_by_state[k];
    }
    outcomes(previews,states,total(states));
    previews.append(elem("p","hint","Actual native provisional preview only. These counts are not complete runtime observations, independently verified semantic truth, or activated normalization/taxonomy rules."));
  }else unavailable(previews,chain?.reason??"not_provisioned");
  const bs=empty("bundle");
  if(b.active){meta(bs,"Bundle",mono(b.active.bundle_id));meta(bs,"Artifact",mono(b.active.artifact_digest));meta(bs,"Runtime version",fmt(b.active.runtime_version));meta(bs,"Recorded gate",b.active.gate_receipt_passed?"Passed":"Unavailable");}
  else unavailable(bs,b.readiness);
  const vv=empty("versions");
  if(d.active_versions?.available){for(const [group,g] of Object.entries(d.active_versions.groups??{})){if(!g.total)continue;heading(vv,label(group));table(vv,["ID","Version","Native digest"],rows(g).map(x=>[x.id,x.version,mono(x.digest)]),g);}}
  else unavailable(vv,d.active_versions?.reason);
  const st=empty("storage");metricGrid(st,[["Physically retained",bytes(r.buffer.physically_retained_bytes),true],["Recoverable",r.buffer.recoverable_by_retention_count],["Receive backlog",r.backlog.recorded_received_pending]]);
  const sv=empty("services");meta(sv,"Rust executable",pill(b.executable));meta(sv,"Runtime bundle",pill(b.readiness));meta(sv,"Live provider / broker probe","Not performed");
}
function render(s){
  if(s.observation_mode==="owner_local_runtime_only_postgres_control"){renderPGRuntime(s);return;}
  const r=s.runtime,c=s.control,fb=s.feedback,b=s.bundle,ma=s.model_accounting,d=s.dashboard_details??{};
  const source=s.source??"—";
  text("identity","Source: "+source+"  ·  Tenant: "+short(s.scope?.tenant_id)+"  ·  Environment: "+short(s.scope?.environment_id));
  const k=empty("kpis"),latest=r.latest_outcomes??{},failed=total(latest)-(n(latest.complete)??0)-(n(latest.received)??0);
  kpi(k,"Accepted observations",r.accepted_observations,"Durable unique observations");
  kpi(k,"Complete",latest.complete,"Latest outcome","ok");
  kpi(k,"Non-complete",Math.max(0,failed),"Latest failures / unknowns","risk");
  kpi(k,"Agent tasks",total(c.task_states),"Scope-wide recorded tasks");
  kpi(k,"Retained buffer",bytes(r.buffer.physically_retained_bytes),fmt(r.buffer.physically_retained_count)+" observations");
  kpi(k,"Model calls",ma.available?ma.calls:null,ma.available?fmt(ma.unsettled_calls)+" unsettled":"Accounting unavailable");
  outcomes(empty("outcomes"),latest,r.accepted_observations??0);
  const agents=empty("agents");
  table(agents,["Owner","Recorded","Active / waiting","Succeeded","Failed / rejected / cancelled"],entries(c.task_states_by_domain).map(([domain,states])=>{
    const terminals=(n(states.SUCCEEDED)??0)+(n(states.FAILED)??0)+(n(states.REJECTED)??0)+(n(states.CANCELLED)??0);
    return [label(domain),fmt(total(states)),fmt(Math.max(0,total(states)-terminals)),fmt(states.SUCCEEDED),fmt(terminals-(n(states.SUCCEEDED)??0))];}));
  heading(agents,"Current task states");outcomes(agents,c.task_states,total(c.task_states));
  if(total(c.waiting_or_terminal_failure_reasons)>0){
    heading(agents,"Recorded waiting / failure reasons");
    for(const [reason,count] of entries(c.waiting_or_terminal_failure_reasons))if(n(count)>0)meta(agents,label(reason),fmt(count));
  }
  const w=d.stand_worker;
  heading(agents,"Persistent stand worker");
  if(w?.available){
    meta(agents,"Daemon lock evidence",label(w.daemon_lock));
    meta(agents,"Last recorded run",label(w.latest_recorded_run?.state));
    meta(agents,"Last recorded tick",time(w.latest_recorded_run?.last_tick_at_epoch));
    meta(agents,"Recovered first attempts (recorded run)",fmt(w.latest_recorded_run?.recovered_initial_attempts_recorded));
    meta(agents,"Recorded provider mode",w.latest_recorded_run?.limits?.enable_loopback_provider?"Explicit local loopback":"Network disabled");
    meta(agents,"Live health probe","Not performed");
    outcomes(agents,w.queue_states,total(w.queue_states));
    table(agents,["Case","Worker handoff","Current task","Owner Parser release","Feedback resolved"],
      (w.recent_jobs??[]).map(j=>[mono(j.case_id),pill(j.state),pill(j.current_case?.task_state),
       j.current_case?.available?(j.current_case.parser_release_recorded?"Recorded":"Not recorded"):"—",
       j.current_case?.feedback_resolution_recorded===true?"Recorded":j.current_case?.feedback_resolution_recorded===false?"Not recorded":"—"]));
    agents.append(elem("p","hint","Worker handoff is the last worker disposition; current owner progress is separately read from the existing case. No automatic publication or activation."));
  }else unavailable(agents,w?.reason??"not_provisioned");
  heading(agents,"Learning control · recorded evidence");
  const learn=d.learning;
  if(learn?.available){
    meta(agents,"Supervisor authority",label(learn.supervisor_authority));
    meta(agents,"Last execution receipt",label(learn.execution));
    meta(agents,"Last activation receipt",label(learn.activation));
    meta(agents,"Semantic manifests",fmt(learn.semantic_manifests));
    meta(agents,"Temporal policy bindings",fmt(learn.temporal_policy_bindings));
    for(const [name,buckets] of [["Learning work",learn.learning_work],["Family evidence",learn.family_evidence],["Family parser",learn.family_parser],["Temporal ticks",learn.temporal_ticks]]){
      if(buckets){heading(agents,name);outcomes(agents,buckets,total(buckets));}
    }
    agents.append(elem("p","hint","Recorded journal statuses only; this read-only view does not probe model provider, Temporal worker or process liveness."));
  }else unavailable(agents,learn?.reason??"not_provisioned");
  const occurrence=d.live_occurrence_learning;
  if(occurrence){
    heading(agents,"Independent live parser learning");
    if(occurrence.available){
      for(const [name,buckets] of [["Observation queue",occurrence.queue],["Agent candidates",occurrence.candidates],["Local publication",occurrence.publication]]){
        heading(agents,name);outcomes(agents,buckets,total(buckets));
      }
      agents.append(elem("p","hint","No content grouping. Queue claims are not provider requests; model accounting is shown separately. Provisional lexical validation is not semantic normalization."));
    }else unavailable(agents,occurrence.reason??"live_occurrence_metadata_unavailable");
  }
  const preview=d.parser_preview;
  if(preview){
    heading(agents,"Hot Rust parser overlay");
    if(preview.configured){
      meta(agents,"Parser overlay",mono(preview.overlay_id));
      meta(agents,"Validation",preview.provisional?"Includes provisional lexical rules":"Reviewed parser rules");
      outcomes(agents,preview.hot_attempts_by_state,total(preview.hot_attempts_by_state));
      agents.append(elem("p","hint","Parser-only native matches. No normalized event completion or taxonomy claim."));
    }else unavailable(agents,preview.reason??"parser_preview_metadata_unavailable");
  }
  const live=d.live_family;
  if(live){
  heading(agents,"Local live family observation");
  if(live.available){
    meta(agents,"Source classification",label(live.source_classification));
    meta(agents,"Recorded source authority",live.source_authority_recorded_active?"Active":"Inactive");
    meta(agents,"Hot attested observations",fmt(live.hot_attested_observations));
    meta(agents,"Live family policy",live.family_configured?(live.family_authority_recorded_active?"Recorded active":"Inactive"):"Not provisioned");
    if(live.family_configured){
      meta(agents,"Classified live unknowns",fmt(live.counts?.classified));
      meta(agents,"Families",fmt(live.family_count));
      meta(agents,"Unsupported",fmt(live.counts?.unsupported_schema));
      meta(agents,"Protected blocked",fmt(live.counts?.protected_blocked));
      meta(agents,"Stored refs",fmt(live.stored_refs));
      meta(agents,"Refs within deadline (availability unverified)",fmt(live.refs_within_deadline_not_availability));
    }
    agents.append(elem("p","hint","Owner-local metadata only. HMAC key and provider are not probed. No fixture, model, or rule publication authority."));
  }else unavailable(agents,live.reason??"live_family_metadata_unavailable");
  }
  const obHeads=["Observation","Received","Outcome","Attempt","Retention","Bytes","Bundle"];
  const obRows=arr=>arr.map(x=>[mono(x.observation_id),time(x.received_at_epoch),pill(x.outcome),fmt(x.active_attempt),
    label(x.availability)+(x.recoverable_by_retention===false?" / not recoverable":""),bytes(x.size_bytes),mono(x.bundle_id)]);
  table(empty("observations"),obHeads,obRows(rows(d.recent_observations)),d.recent_observations);
  table(empty("failures"),obHeads,obRows(rows(d.recent_noncomplete)),d.recent_noncomplete);
  const fbs=empty("feedback-summary");
  if(fb.available){
    metricGrid(fbs,[["Journal entries",fb.failure_journal_entries],["Not yet consumed",fb.unconsumed_failure_journal_entries]]);
    outcomes(fbs,fb.occurrences,total(fb.occurrences));
  }else unavailable(fbs,fb.reason);
  table(empty("feedback"),["Observation","Attempt","Outcome","Owner","State","Task"],
    rows(d.recent_feedback).map(x=>[mono(x.observation_id),fmt(x.attempt),pill(x.outcome),label(x.owner_domain),pill(x.status),mono(x.task_id)]),d.recent_feedback);
  table(empty("tasks"),["Task","Owner / kind","State","Reason","Last update","Checkpoint model / tool"],
    rows(d.recent_tasks).map(x=>[mono(x.task_id),label(x.domain)+" / "+label(x.kind),pill(x.state),label(x.reason),
      x.updated_at??"—",fmt(x.checkpoint_model_calls)+" / "+fmt(x.checkpoint_tool_calls)]),d.recent_tasks);
  const bs=empty("bundle");
  if(b.active){
    meta(bs,"Bundle",mono(b.active.bundle_id));meta(bs,"Artifact",mono(b.active.artifact_digest));
    meta(bs,"Runtime version",fmt(b.active.runtime_version));meta(bs,"Recorded gate receipt",b.active.gate_receipt_passed?"Passed":"Unavailable");
    meta(bs,"Frozen example receipt",b.active.frozen_suite_record_present?"Present":"Unavailable");
    metricGrid(bs,entries(b.active.gate_passed_examples_by_category).map(([x,y])=>[label(x)+" controls",y]));
  }else unavailable(bs,b.readiness);
  const vv=empty("versions");
  if(d.active_versions?.available){
    for(const group of ["parsers","normalizers","taxonomies","parser_components","module_definitions"]){
      const g=d.active_versions.groups?.[group];
      if(!g||g.total===0)continue;
      heading(vv,label(group)+" · "+fmt(g.total));
      table(vv,["ID","Version","Native digest"],rows(g).map(x=>[x.id??"—",x.version??"—",mono(x.digest)]),g);
    }
  }else unavailable(vv,d.active_versions?.reason);
  const sv=empty("services");
  meta(sv,"Rust executable content",pill(b.executable));
  meta(sv,"Active bundle metadata",pill(b.readiness));
  meta(sv,"Runtime live process",label(s.external_observations.runtime_process));
  meta(sv,"Native gate reexecution",label(b.gate_reexecution));
  meta(sv,"NATS broker",label(s.external_observations.nats));
  meta(sv,"Temporal service",label(s.external_observations.temporal));
  meta(sv,"Model provider reachability",label(s.external_observations.provider));
  meta(sv,"Source delivery measurement",label(s.external_observations.source_delivery));
  meta(sv,"Distributed health",label(s.external_observations.distributed_health));
  sv.append(elem("p","hint","No current network or process probe. Published outbox receipts below are historical delivery evidence, not current broker readiness."));
  const st=empty("storage"),cap=s.configured_capacity,buf=r.buffer;
  metricGrid(st,[["Buffer physically retained",bytes(buf.physically_retained_bytes),true],
    ["Recoverable by retention",bytes(buf.recoverable_by_retention_bytes),true],
    ["Expired, not swept",buf.expired_unswept_count],["Recorded receive backlog",r.backlog.recorded_received_pending],
    ["Configured source count",cap.source_buffer_count],["Configured source bytes",bytes(cap.source_buffer_bytes),true]]);
  meta(st,"Configured retention TTL",fmt(cap.ttl_seconds)+" sec");
  meta(st,"Replays",fmt(r.replay_attempts));meta(st,"Duplicate deliveries",fmt(r.accepted_duplicate_deliveries));
  const de=empty("delivery");heading(de,"Control outbox");metricGrid(de,[["Published receipts",c.outbox.published_receipts],["Pending broker wire",c.outbox.pending_wire],
    ["Pending internal",c.outbox.pending_internal],["Export confirmed interpretations",r.export.confirmed_current_interpretations],
    ["Export unconfirmed interpretations",r.export.unconfirmed_current_interpretations]]);
  const mo=empty("models");
  if(ma.available){
    metricGrid(mo,[["Ledger calls",ma.calls],["Unsettled calls",ma.unsettled_calls],["Known settled input tokens",ma.known_settled_input_tokens],
      ["Known settled output tokens",ma.known_settled_output_tokens],["Outstanding max input tokens",ma.outstanding_reserved_input_tokens],["Outstanding max output tokens",ma.outstanding_reserved_output_tokens]]);
    meta(mo,"Actual totals",ma.accounting_complete?"All accounted":"Uncertain / incomplete");
    if(Array.isArray(ma.costs_by_payer_currency)&&ma.costs_by_payer_currency.length)
       table(mo,["Payer / currency","Settled","Outstanding max","Actual"],
       ma.costs_by_payer_currency.map(x=>[label(x.payer)+" / "+x.currency,fmt(x.known_settled),fmt(x.outstanding_max_reserved),fmt(x.actual)]));
    outcomes(mo,ma.call_states,ma.calls??0);
  }else unavailable(mo,ma.reason);
  const steps=empty("steps");heading(steps,"Recorded F03 tool effects");
  if(d.tool_effects?.available)outcomes(steps,d.tool_effects.counts,total(d.tool_effects.counts));
  else unavailable(steps,d.tool_effects?.reason);
  heading(steps,"Durable F02 steps");
  if(d.step_counts?.available){
    table(steps,["Kind","Planned","Running","Settled","Unknown"],
      entries(d.step_counts.by_kind).map(([kind,m])=>[label(kind),fmt(m.planned),fmt(m.running),fmt(m.settled),fmt(m.unknown)]));
  }else unavailable(steps,d.step_counts?.reason);
  steps.append(elem("p","hint","Private owner tool feedback and narrative traces are not read by this console."));
}
function state(kind,message,detail){
  const status=$("status"), notice=$("notice"),content=$("content");
  status.className="status "+kind;status.textContent=message;
  notice.hidden=false;notice.className="notice"+(kind==="warn"?" warning":"");notice.textContent=detail;
  content.classList.toggle("stale",kind==="warn"&&last!==null);
}
async function refreshResults(){
  const view=$("results-content"),note=$("results-note");
  try{
    const response=await fetch("/api/results",{headers:{"Authorization":"Bearer "+token},cache:"no-store",
      credentials:"omit",referrerPolicy:"no-referrer",mode:"same-origin",signal:AbortSignal.timeout(8000)});
    const body=await response.json();
    if(response.status===403){lastResults=null;view.hidden=true;return;}
    if(typeof body.reason==="string"&&body.reason.startsWith("pg_results_")){
      lastResults=null;renderOwnerResults({});view.hidden=false;view.classList.remove("stale");
      note.textContent="PostgreSQL owner results unavailable: "+label(body.reason)+". No stale SQLite control counters are displayed.";return;
    }
    if(!response.ok||body.available!==true){
      view.classList.toggle("stale",lastResults!==null);
      note.textContent=lastResults?"Showing stale owner results from "+time(lastResults.observed_at_epoch)+". Current read unavailable.":"Owner results unavailable.";
      return;
    }
    renderOwnerResults(body.results);lastResults=body.results;view.hidden=false;view.classList.remove("stale");
    note.textContent="Owner results observed at "+time(lastResults.observed_at_epoch)+" · Read-only, no provider call or runtime mutation.";
  }catch(_){
    view.classList.toggle("stale",lastResults!==null);
    note.textContent=lastResults?"Showing stale owner results from "+time(lastResults.observed_at_epoch)+". Current read unavailable.":"Owner results unavailable.";
  }
}
async function refresh(){
  if(busy||!token)return;
  busy=true;$("refresh").disabled=true;
  try{
    await refreshResults();
    const response=await fetch("/api/snapshot",{headers:{"Authorization":"Bearer "+token},cache:"no-store",
      credentials:"omit",referrerPolicy:"no-referrer",mode:"same-origin",signal:AbortSignal.timeout(8000)});
    const body=await response.json();
    if(response.status===403){
      try{sessionStorage.removeItem("ares-dashboard-access");}catch(_){}
      token=null;last=null;lastResults=null;$("results-content").hidden=true;$("content").hidden=true;text("identity","No authorized snapshot.");
      state("warn","Access unavailable","Owner capability rejected or stand identity changed. Restart the local console and use its private link.");
    }else if(body.reason==="postgres_control_results_required"){
      last=null;lastResults=null;$("results-content").hidden=true;$("content").hidden=true;text("identity","PostgreSQL control authority");
      state("warn","PostgreSQL results required","SQLite control results are no longer authoritative. Use the private PostgreSQL results surface; no stale results are displayed.");
    }else if(!response.ok||body.available!==true){
      state("warn","Snapshot unavailable",(last?"Showing stale data from "+time(last.observed_at_epoch)+". ":"")+
        "Current read: "+label(body.reason??"unavailable")+". No state was inferred.");
    }else{
      render(body.snapshot);last=body.snapshot;$("content").hidden=false;
      state("good","Snapshot observed", "Read at "+time(last.observed_at_epoch)+". Auto-refresh every 5 seconds; no control actions or live service probes.");
    }
  }catch(_){
    state("warn","Snapshot unavailable",last?"Showing stale data from "+time(last.observed_at_epoch)+". Local snapshot could not be read.":"No snapshot could be read; nothing is inferred.");
  }finally{busy=false;$("refresh").disabled=false;}
}
getToken();$("refresh").addEventListener("click",refresh);
if(token){refresh();setInterval(refresh,5000);}
else{$("refresh").disabled=true;state("pending","Awaiting access","Open the private owner-local URL printed by the dashboard command. No data is loaded until access is verified.");}
"""
