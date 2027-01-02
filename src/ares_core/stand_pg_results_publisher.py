"""Private read-only observer role, exact scoped projection and atomic web snapshot.

Setup is explicit and requires private admin/migration credentials. The running
publisher has only two observer credentials, SELECT on fixed scoped views,
no access to underlying tables, no provider secret, no public network.
"""
from pathlib import Path
import argparse,os,re,signal,stat,time
from threading import Event
from uuid import uuid4

from .contracts import canonical_json,content_digest,load_json,validate_id
from .runtime_stand import CONFIG,_decode_config,_owned_file,_private_dir,_read_json
from .stand_observability import _readonly
from .postgres_control_binding import local_marker
from .stand_owner_results import k01_policy,need,_tool_trace,unavailable
from .stand_dashboard_data import _enum,_integer,_identifier,_digest,_page
from .knowledge_registry import _pg_tx
from .stand_pg_results import control_results

ROOT=Path("/var/lib/ares")
SNAPSHOT="pg-owner-results.json"
FORMAT="ares.pg.owner-results/1"
LIMIT=25
MAX_BYTES=1024*1024
FRESH_SECONDS=25
POLL_SECONDS=5
HOSTS={"control":("pg-control-db","ares_control","ares_control","ares_f02","ares_observer_control","/run/pg-control"),
       "knowledge":("k01-db","ares_k01","ares_k01","ares_knowledge","ares_observer_k01","/run/k01")}
ROLES=("admin","migrate","observer")
PHASES=("binding","control_projection","knowledge_projection","snapshot","stale","initializing","identity_changed")
CONTROL_VIEWS={"f02_migrations","p2_control_binding","p1_queue","p1_job","p2_claim_task","f02_history","f04_call","provider_egress_handoff","k06_feedback","k06_occurrences","k06_work","candidate_results","publication_results","overlay_results","overlay_head","review_evidence","trace_events","trace_meta","recheck_results","recheck_meta","normalization_drafts","taxonomy_drafts","draft_meta"}
K01_VIEWS={"k01_stand_binding","current_heads","candidate_counts"}

def _secret(which,role):
    need(which in HOSTS and role in ROLES)
    path=Path(HOSTS[which][5])/role
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno());need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o444 and st.st_size==65)
        data=f.read(66);need(re.fullmatch(rb"[a-f0-9]{64}\n",data) is not None)
        return data[:-1].decode("ascii")

def dsn(which,role):
    from psycopg.conninfo import make_conninfo
    host,db,user,*_=HOSTS[which]
    return make_conninfo(host=host,port=5432,dbname=db,user=user+"_"+role,password=_secret(which,role),connect_timeout=5)

def bindings(root):
    root=_private_dir(Path(root));cfg=_read_json(root/CONFIG,32768,private=True)
    scope,source,operator,_,_=_decode_config(cfg);identity={"scope":scope,"source":source,"operator_id":operator}
    marker=local_marker(root)
    need(all(marker[k]==v for k,v in identity.items()) and marker["config_digest"]==content_digest(cfg))
    with _readonly(root,"state.db") as state:
        k=k01_policy(state,scope,source,operator)
    need(k is not None and k["state"]=="active" and k["schema"]==HOSTS["knowledge"][3] and marker["schema"]==HOSTS["control"][3])
    return identity,marker,k

def _literal(connection,value):
    from psycopg import sql
    return sql.Literal(value).as_string(connection)

def _sha(expr):
    return "encode(sha256(convert_to("+expr+",'UTF8')),'hex')"

def control_views(c,marker,base):
    """Fixed scope-literal projections. No underlying table privilege."""
    from psycopg import sql
    b=sql.Identifier(base).as_string(c)
    key=_literal(c,canonical_json(marker["scope"]).decode());stream=_literal(c,marker["runtime_stream_id"])
    source=_literal(c,marker["source"]);operator=_literal(c,marker["operator_id"])
    where=lambda a="":f"{a}scope={key} AND {a}stream={stream} AND {a}source={source} AND {a}operator_id={operator}"
    scoped=lambda a="":f"{a}scope={key}"
    feedback_ids=f"SELECT id FROM {b}.k06_feedback WHERE {scoped()} AND origin::jsonb->>'stream_id'={stream} AND origin::jsonb->>'source'={source}"
    has_norm=c.execute("SELECT to_regclass(%s) IS NOT NULL AND to_regclass(%s) IS NOT NULL",(base+".p5_norm_draft_request",base+".p5_norm_draft_execution")).fetchone()[0]
    has_tax=c.execute("SELECT to_regclass(%s) IS NOT NULL AND to_regclass(%s) IS NOT NULL",(base+".p6_tax_draft_request",base+".p6_tax_draft_execution")).fetchone()[0]
    has_review_request=c.execute("SELECT to_regclass(%s) IS NOT NULL",(base+".p4_review_request",)).fetchone()[0]
    extra_tasks=(f" UNION SELECT draft_task FROM {b}.p5_norm_draft_request WHERE {where()}" if has_norm else "")
    extra_tasks+=(f" UNION SELECT draft_task FROM {b}.p6_tax_draft_request WHERE {where()}" if has_tax else "")
    extra_tasks+=(f" UNION SELECT reviewer_task FROM {b}.p4_review_request WHERE {where()}" if has_review_request else "")
    task_ids=f"""SELECT task FROM {b}.p2_claim_task WHERE {where()}
        UNION SELECT task FROM {b}.k06_work WHERE {scoped()} AND feedback IN ({feedback_ids})
        UNION SELECT id FROM {b}.f02_history WHERE {scoped()} AND kind='task' AND value::jsonb#>>'{{trigger_ref,entity,id}}' IN ({feedback_ids})"""+extra_tasks
    # All selected JSON blobs below are fixed metadata-only contract bodies.
    # History/call/origin documents are reconstructed, so no unrelated fields
    # or protected material can be queried by the observer.
    views={
      "f02_migrations":f"SELECT version,checksum FROM {b}.f02_migrations",
      "p2_control_binding":f"SELECT scope,stream,source,operator_id,binding_id,body,digest FROM {b}.p2_control_binding WHERE {where()}",
      "p1_queue":f"SELECT scope,stream,source,operator_id,body,digest,cursor,revoked FROM {b}.p1_queue WHERE {where()}",
      "p1_job":f"SELECT scope,stream,source,operator_id,observation,attempt,first_seq,expires,revision,state,body,digest,lease_until FROM {b}.p1_job WHERE {where()}",
      "p2_claim_task":f"SELECT scope,stream,source,operator_id,observation,attempt,task FROM {b}.p2_claim_task WHERE {where()}",
      "f02_history":f"""SELECT scope,kind,id,revision,jsonb_build_object(
        'owner_domain',value::jsonb->'owner_domain','kind',value::jsonb->'kind','state',value::jsonb->'state',
        'reason_code',value::jsonb->'reason_code','updated_at',value::jsonb->'updated_at','task_id',value::jsonb->'task_id',
        'request',jsonb_build_object('call_id',value::jsonb#>'{{request,call_id}}','request_digest',value::jsonb#>'{{request,request_digest}}'),
        'evidence',jsonb_build_object('transport_provenance',value::jsonb#>'{{evidence,transport_provenance}}'))::text AS value
        FROM {b}.f02_history WHERE {scoped()} AND ((kind='task' AND id IN ({task_ids})) OR (kind='effect' AND value::jsonb->>'task_id' IN ({task_ids})))""",
      "f04_call":f"""SELECT scope,call_id,task_id,operation_id,created_at,state,reason,request_digest,
        jsonb_build_object('route_kind',request::jsonb->'route_kind')::text request,
        jsonb_build_object('actual_input_tokens',result::jsonb->'actual_input_tokens','actual_output_tokens',result::jsonb->'actual_output_tokens')::text result
        FROM {b}.f04_call WHERE {scoped()} AND task_id IN ({task_ids})""",
      "provider_egress_handoff":f"SELECT scope,call_id FROM {b}.provider_egress_handoff WHERE {scoped()} AND call_id IN (SELECT call_id FROM {b}.f04_call WHERE {scoped()} AND task_id IN ({task_ids}))",
      "k06_feedback":f"""SELECT scope,id,jsonb_build_object('source',origin::jsonb->'source','outcome',origin::jsonb->'outcome')::text origin
        FROM {b}.k06_feedback WHERE {scoped()} AND origin::jsonb->>'stream_id'={stream} AND origin::jsonb->>'source'={source}""",
      "k06_occurrences":f"""SELECT scope,stream,observation,revision,feedback,CASE WHEN resolution IS NULL THEN NULL ELSE 'recorded' END resolution
        FROM {b}.k06_occurrences WHERE {scoped()} AND stream={stream} AND feedback IN ({feedback_ids})""",
      "k06_work":f"SELECT scope,feedback,domain,task FROM {b}.k06_work WHERE {scoped()} AND feedback IN ({feedback_ids})",
      "candidate_results":f"""SELECT observation,attempt,task,rule::jsonb->>'id' rule_id,rule::jsonb->>'version' rule_version,
        rule::jsonb->>'codec' codec,body::jsonb->>'candidate_digest' candidate_digest,
        ({_sha("body")}=digest AND {_sha("rule")}=body::jsonb->>'candidate_digest') integrity,
        body::jsonb#>'{{trace,tools}}' tools,body::jsonb#>'{{trace,witness_verified}}' witness,
        body::jsonb#>'{{trace,possible_handoffs}}' handoffs,body::jsonb#>'{{trace,model_calls}}' model_calls,
        body::jsonb#>'{{trace,tool_calls}}' tool_calls FROM {b}.p3_candidate WHERE {where()}""",
      "publication_results":f"""SELECT observation,attempt,body::jsonb->>'state' state,
        ({_sha("body")}=digest) integrity FROM {b}.p3_publication WHERE {where()}""",
      "overlay_head":f"""SELECT h.overlay_id,h.generation,e.state export_state,
        (h.digest=o.digest AND {_sha("o.body")}=o.digest) integrity,
        jsonb_array_length(o.body::jsonb#>'{{artifact,parsers}}') rule_count,
        jsonb_array_length(o.body::jsonb->'provisional_rules') provisional_count
        FROM {b}.p3_overlay_head h JOIN {b}.p3_overlay o USING(scope,stream,source,operator_id,overlay_id)
        JOIN {b}.p3_export e ON e.scope=h.scope AND e.stream=h.stream AND e.source=h.source AND e.operator_id=h.operator_id AND e.generation=h.generation AND e.overlay_id=h.overlay_id
        WHERE {where("h.")}""",
      "overlay_results":f"""SELECT h.overlay_id,r.value->'ref'->>'id' rule_id,r.value->'ref'->>'version' rule_version,
        r.value->'ref'->>'digest' native_digest,r.value->>'codec' codec,
        EXISTS(SELECT 1 FROM jsonb_array_elements(o.body::jsonb->'provisional_rules') p WHERE p->'parser'->>'digest'=r.value->'ref'->>'digest') provisional
        FROM {b}.p3_overlay_head h JOIN {b}.p3_overlay o USING(scope,stream,source,operator_id,overlay_id),
        LATERAL jsonb_array_elements(o.body::jsonb#>'{{artifact,parsers}}') r
        WHERE {where("h.")} AND h.digest=o.digest AND {_sha("o.body")}=o.digest""",
    }
    # Evidence tables are additive across P4 migration versions. Availability
    # is explicit, never manufactured zero when a lane is not provisioned.
    has_observed=c.execute("SELECT to_regclass(%s) IS NOT NULL",(base+".p4_observed_evidence",)).fetchone()[0]
    has_review=c.execute("SELECT to_regclass(%s) IS NOT NULL",(base+".p4_review_request",)).fetchone()[0]
    observed=f"(SELECT count(*) FROM {b}.p4_observed_evidence WHERE {where()})" if has_observed else "NULL::bigint"
    distinct=f"(SELECT count(*) FROM {b}.p4_observed_evidence WHERE {where()} AND distinct_from_teaching)" if has_observed else "NULL::bigint"
    review=f"(SELECT count(*) FROM {b}.p4_review_request WHERE {where()})" if has_review else "NULL::bigint"
    has_execution=c.execute("SELECT to_regclass(%s) IS NOT NULL",(base+".p4_review_execution",)).fetchone()[0]
    def exec_count(condition):
        return f"(SELECT count(*) FROM {b}.p4_review_execution WHERE {where()} AND {condition})" if has_execution else "NULL::bigint"
    integrity=(f"NOT EXISTS(SELECT 1 FROM {b}.p4_review_execution WHERE {where()} AND ({_sha('body')} IS DISTINCT FROM digest OR body::jsonb->>'state' IS DISTINCT FROM state OR (state='reviewed' AND COALESCE(body::jsonb->>'verdict','') NOT IN ('agree','disagree','insufficient'))))" if has_execution else "true")
    views["review_evidence"]=f"""SELECT {observed} observed,{distinct} distinct_samples,{review} review_requests,
       {exec_count("state='started'")} started,{exec_count("state='reviewed'")} reviewed,{exec_count("state='needs_reconcile'")} uncertain,
       {exec_count("state='reviewed' AND body::jsonb->>'verdict'='agree'")} agreed,
       {exec_count("state='reviewed' AND body::jsonb->>'verdict'='disagree'")} disagreed,
       {exec_count("state='reviewed' AND body::jsonb->>'verdict'='insufficient'")} insufficient,{integrity} integrity"""

    has_trace=c.execute("SELECT to_regclass(%s) IS NOT NULL",(base+".p5_agent_trace",)).fetchone()[0]
    views["trace_meta"]="SELECT "+("true" if has_trace else "false")+" available"
    # Migration 014 may not yet be installed. No fabricated zero or raw trace.
    # The observer view projects only fixed enum/status/digest scalars.
    if has_trace:
        views["trace_events"]=f"""SELECT task,sequence,body::jsonb->>'kind' kind,
          body::jsonb->>'action' action,body::jsonb->>'tool_id' tool_id,body::jsonb->>'state' state,
          body::jsonb->>'status' status,body::jsonb->>'reason' reason,
          body::jsonb#>>'{{feedback,category}}' feedback_category,
          body::jsonb#>'{{feedback,blocking}}' blocking,({_sha("body")}=digest) integrity
          FROM {b}.p5_agent_trace WHERE {where()}"""
    else:
        views["trace_events"]="SELECT NULL::text task,NULL::bigint sequence,NULL::text kind,NULL::text action,NULL::text tool_id,NULL::text state,NULL::text status,NULL::text reason,NULL::text feedback_category,NULL::jsonb blocking,NULL::boolean integrity WHERE false"
    has_recheck=c.execute("SELECT to_regclass(%s) IS NOT NULL",(base+".p5_occurrence_recheck",)).fetchone()[0]
    views["recheck_meta"]="SELECT "+("true" if has_recheck else "false")+" available"
    if has_recheck:
        views["recheck_results"]=f"""SELECT observation,attempt,body::jsonb->>'state' state,
            body::jsonb->>'reason' reason,body::jsonb->>'overlay_id' overlay_id,body::jsonb#>>'{{parser,id}}' rule_id,
            body::jsonb#>>'{{parser,version}}' rule_version,body::jsonb#>>'{{parser,digest}}' native_digest,
            ({_sha("body")}=digest AND body::jsonb->'provider_handoffs'='0'::jsonb AND
                body::jsonb->'capture_semantics_verified'='false'::jsonb) integrity
            FROM {b}.p5_occurrence_recheck WHERE {where()}"""
    else:
        views["recheck_results"]="SELECT NULL::text observation,NULL::bigint attempt,NULL::text state,NULL::text reason,NULL::text overlay_id,NULL::text rule_id,NULL::text rule_version,NULL::text native_digest,NULL::boolean integrity WHERE false"
    views["draft_meta"]="SELECT "+("true" if has_norm else "false")+" normalization_available,"+("true" if has_tax else "false")+" taxonomy_available"
    if has_norm:
        views["normalization_drafts"]=f"""SELECT r.proposer_task,r.draft_task,r.expires,COALESCE(e.state,'requested') state,
          e.body::jsonb->>'reason' reason,e.body::jsonb->>'candidate_digest' candidate_digest,
          e.body::jsonb#>'{{proof,native_parity}}' native_parity,e.body::jsonb#>'{{proof,draft_applicable}}' draft_applicable,
          e.body::jsonb#>>'{{proof,observed_outcome}}' observed_outcome,
          ({_sha("r.body")}=r.digest AND r.body::jsonb->>'semantic_ground_truth_verified'='false'
           AND (e.body IS NULL OR ({_sha("e.body")}=e.digest AND e.body::jsonb->>'state'=e.state
             AND (e.state!='drafted' OR ({_sha("e.rule")}=e.body::jsonb->>'candidate_digest'
               AND e.body::jsonb#>>'{{proof,semantic_ground_truth_verified}}'='false'
               AND e.body::jsonb#>>'{{proof,independent_controls_verified}}'='false'
               AND e.body::jsonb#>>'{{proof,publication_authority}}'='false'
               AND e.body::jsonb#>>'{{proof,activation_authority}}'='false'))))) integrity
          FROM {b}.p5_norm_draft_request r LEFT JOIN {b}.p5_norm_draft_execution e
          ON e.scope=r.scope AND e.stream=r.stream AND e.source=r.source AND e.operator_id=r.operator_id
          AND e.proposer_task=r.proposer_task AND e.draft_task=r.draft_task WHERE {where("r.")}"""
    else:
        views["normalization_drafts"]="SELECT NULL::text proposer_task,NULL::text draft_task,NULL::bigint expires,NULL::text state,NULL::text reason,NULL::text candidate_digest,NULL::jsonb native_parity,NULL::jsonb draft_applicable,NULL::text observed_outcome,NULL::boolean integrity WHERE false"
    if has_tax:
        views["taxonomy_drafts"]=f"""SELECT r.proposer_task,r.draft_task,r.expires,COALESCE(e.state,'requested') state,
          e.body::jsonb->>'reason' reason,e.body::jsonb->>'candidate_digest' candidate_digest,
          e.body::jsonb#>'{{proof,native_parity}}' native_parity,e.body::jsonb#>'{{proof,draft_applicable}}' draft_applicable,
          e.body::jsonb#>>'{{proof,observed_outcome}}' observed_outcome,
          e.body::jsonb#>'{{proof,native_preview_executed}}' native_preview_executed,
          e.body::jsonb#>'{{proof,matches_owner_catalog}}' matches_owner_catalog,
          e.body::jsonb#>'{{proof,class_module_semantics_approved}}' class_module_semantics_approved,
          e.body::jsonb#>>'{{proof,reason}}' proof_reason,
          ({_sha("r.body")}=r.digest AND r.body::jsonb->>'semantic_ground_truth_verified'='false'
           AND (e.body IS NULL OR ({_sha("e.body")}=e.digest AND e.body::jsonb->>'state'=e.state
             AND (e.state NOT IN ('drafted','proposed_unverified') OR ({_sha("e.rule")}=e.body::jsonb->>'candidate_digest'
               AND e.body::jsonb#>>'{{proof,semantic_ground_truth_verified}}'='false'
               AND e.body::jsonb#>>'{{proof,independent_controls_verified}}'='false'
               AND e.body::jsonb#>>'{{proof,class_module_semantics_approved}}'='false'
               AND e.body::jsonb#>>'{{proof,publication_authority}}'='false'
               AND e.body::jsonb#>>'{{proof,activation_authority}}'='false'))))) integrity
          FROM {b}.p6_tax_draft_request r LEFT JOIN {b}.p6_tax_draft_execution e
          ON e.scope=r.scope AND e.stream=r.stream AND e.source=r.source AND e.operator_id=r.operator_id
          AND e.proposer_task=r.proposer_task AND e.draft_task=r.draft_task WHERE {where("r.")}"""
    else:
        views["taxonomy_drafts"]="SELECT NULL::text proposer_task,NULL::text draft_task,NULL::bigint expires,NULL::text state,NULL::text reason,NULL::text candidate_digest,NULL::jsonb native_parity,NULL::jsonb draft_applicable,NULL::text observed_outcome,NULL::jsonb native_preview_executed,NULL::jsonb matches_owner_catalog,NULL::jsonb class_module_semantics_approved,NULL::text proof_reason,NULL::boolean integrity WHERE false"
    need(set(views)==CONTROL_VIEWS);return views

def knowledge_views(c,identity,base):
    from psycopg import sql
    b=sql.Identifier(base).as_string(c);key=_literal(c,canonical_json(identity["scope"]).decode())
    # Extract metadata scalars only, perform checks inside PG without returning
    # manifests, evidence, candidate bodies, content or other tenants.
    heads=f"""SELECT h.domain,h.kind,h.entity_id,r.version,h.digest,r.ordinal,c.manifest::jsonb->>'content_digest' native_digest,
      ({_sha("c.manifest")}=h.digest AND r.gate_receipt::jsonb->>'candidate_digest'=h.digest AND
       (r.gate_receipt::jsonb->>'passed')='true' AND
       NOT EXISTS(SELECT 1 FROM jsonb_each(r.gate_receipt::jsonb->'checks') x WHERE x.value!='true'::jsonb)) gate_passed,
      (SELECT count(*) FROM jsonb_object_keys(r.gate_receipt::jsonb->'checks')) gate_checks,
      jsonb_array_length(c.manifest::jsonb->'dependencies') dependency_count,r.gate_receipt
      FROM {b}.k01_heads h JOIN {b}.k01_releases r ON h.scope=r.scope AND h.digest=r.digest
      JOIN {b}.k01_candidates c ON h.scope=c.scope AND h.digest=c.digest
      WHERE h.scope={key} AND h.kind='rule' AND h.domain IN ('parser','normalization','taxonomy')"""
    return {"k01_stand_binding":f"SELECT scope,digest,body FROM {b}.k01_stand_binding WHERE scope={key}",
            "current_heads":heads,
            "candidate_counts":f"""SELECT c.domain,count(*) staged FROM {b}.k01_candidates c
                WHERE c.scope={key} AND c.kind='rule' AND c.domain IN ('parser','normalization','taxonomy')
                AND NOT EXISTS(SELECT 1 FROM {b}.k01_releases r WHERE r.scope=c.scope AND r.digest=c.digest) GROUP BY c.domain"""}

def _role_flags(c,user):
    return c.execute("SELECT rolcanlogin,rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls,rolinherit FROM pg_roles WHERE rolname=%s",(user,)).fetchone()

def setup_role(admin,migrate,observer,which,identity,marker,k01_binding=None):
    """Owner-approved idempotent infrastructure provisioning only."""
    import psycopg
    from psycopg import sql
    _,db,prefix,base,view_schema,_=HOSTS[which]
    username=prefix+"_observer";ident=sql.Identifier(username);schema=sql.Identifier(view_schema)
    with psycopg.connect(admin) as c:
        need(c.execute("SELECT current_user,current_database()").fetchone()==(prefix+"_admin",db))
        c.execute("SET LOCAL password_encryption TO 'scram-sha-256'")
        row=_role_flags(c,username)
        if row is None:
            c.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD {}").format(ident,sql.Literal(_secret(which,"observer"))))
        need(_role_flags(c,username)==(True,False,False,False,False,False,False))
        need(c.execute("SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.member WHERE r.rolname=%s",(username,)).fetchone() is None)
        c.execute(sql.SQL("ALTER ROLE {} SET default_transaction_read_only TO on").format(ident))
        c.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM {}").format(sql.Identifier(db),ident))
        c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(db),ident))
    with psycopg.connect(migrate) as c:
        need(c.execute("SELECT current_user,current_database()").fetchone()==(prefix+"_migrate",db))
        c.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(schema))
        need(c.execute("SELECT pg_get_userbyid(nspowner)=current_user FROM pg_namespace WHERE nspname=%s",(view_schema,)).fetchone()==(True,))
        definitions=control_views(c,marker,base) if which=="control" else knowledge_views(c,identity,base)
        existing=c.execute("SELECT relname,relkind,pg_get_userbyid(relowner)=current_user FROM pg_class WHERE relnamespace=to_regnamespace(%s)",(view_schema,)).fetchall()
        need(all(kind=="v" and owner and name in definitions for name,kind,owner in existing))
        if existing:
            binding_view="p2_control_binding" if which=="control" else "k01_stand_binding"
            need(any(name==binding_view for name,_,_ in existing))
            old=c.execute(sql.SQL("SELECT body,digest FROM {}").format(sql.Identifier(view_schema,binding_view))).fetchall()
            need(len(old)==1)
            body=load_json(old[0][0]);need(content_digest(body)==old[0][1] and all(body.get(key)==value for key,value in identity.items()))
            if which=="control":need(body==marker)
            elif k01_binding is not None:need(body=={key:value for key,value in k01_binding.items() if key!="state"})
        c.execute(sql.SQL("REVOKE ALL ON SCHEMA {} FROM PUBLIC,{}").format(schema,ident))
        c.execute(sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(schema,ident))
        for name,definition in definitions.items():
            view=sql.Identifier(view_schema,name)
            c.execute(sql.SQL("CREATE OR REPLACE VIEW {} WITH (security_barrier=true) AS ").format(view)+sql.SQL(definition))
            c.execute(sql.SQL("REVOKE ALL ON TABLE {} FROM PUBLIC,{}").format(view,ident))
            c.execute(sql.SQL("GRANT SELECT ON TABLE {} TO {}").format(view,ident))
    verify_role(observer,which)

def verify_role(connection_string,which):
    """Observer role cannot read underlying tables or write anything."""
    import psycopg
    _,db,prefix,base,view_schema,_=HOSTS[which];username=prefix+"_observer"
    views=CONTROL_VIEWS if which=="control" else K01_VIEWS
    with psycopg.connect(connection_string) as c:
        row=c.execute("""SELECT current_user,current_database(),current_setting('transaction_read_only'),
              has_database_privilege(current_user,current_database(),'CREATE'),
              has_database_privilege(current_user,current_database(),'TEMP'),
              has_schema_privilege(current_user,%s,'CREATE'),has_schema_privilege(current_user,%s,'USAGE')""",(view_schema,base)).fetchone()
        need(row==(username,db,"on",False,False,False,False))
        need(_role_flags(c,username)==(True,False,False,False,False,False,False))
        need(c.execute("SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.member WHERE r.rolname=%s",(username,)).fetchone() is None)
        rows=c.execute("""SELECT n.nspname,t.relname,t.relkind,
          has_table_privilege(current_user,t.oid,'SELECT'),
          has_any_column_privilege(current_user,t.oid,'SELECT'),
          has_table_privilege(current_user,t.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'),
          has_any_column_privilege(current_user,t.oid,'INSERT,UPDATE,REFERENCES')
          FROM pg_class t JOIN pg_namespace n ON n.oid=t.relnamespace
          WHERE n.nspname IN (%s,%s) AND t.relkind IN ('r','p','v','m','f')""",(base,view_schema)).fetchall()
        seen=set()
        for namespace,name,kind,read,colread,write,colwrite in rows:
            if namespace==view_schema:
                need(kind=="v" and name in views and read and colread and not(write or colwrite));seen.add(name)
            else:need(not(read or colread or write or colwrite))
        need(seen==views)
        need(c.execute("""SELECT 1 FROM pg_namespace n WHERE n.nspname NOT IN (%s,'pg_catalog','information_schema')
          AND n.nspname NOT LIKE 'pg_toast%%' AND n.nspname NOT LIKE 'pg_temp%%'
          AND has_schema_privilege(current_user,n.oid,'USAGE,CREATE') LIMIT 1""",(view_schema,)).fetchone() is None)
        need(c.execute("""SELECT 1 FROM pg_class t JOIN pg_namespace n ON n.oid=t.relnamespace
           WHERE n.nspname IN (%s,%s) AND t.relkind='S' AND has_sequence_privilege(current_user,t.oid,'USAGE,SELECT,UPDATE') LIMIT 1""",(base,view_schema)).fetchone() is None)

def knowledge_projection(dsn_string,identity,k,*,limit=LIMIT):
    schema=HOSTS["knowledge"][4]
    expected={key:value for key,value in k.items() if key!="state"}
    key=canonical_json(identity["scope"]).decode()
    with _pg_tx(dsn_string,schema,write=False) as db:
        db.execute("SET LOCAL statement_timeout TO '5000ms'")
        r=db.execute("SELECT digest,body FROM k01_stand_binding WHERE scope=?",(key,)).fetchone()
        need(r is not None and tuple(r)==(content_digest(expected),canonical_json(expected).decode()))
        staged=dict(db.execute("SELECT domain,staged FROM candidate_counts").fetchall())
        groups={}
        from .domains.rules import token,version
        for domain in ("parser","normalization","taxonomy"):
            rows=db.execute("""SELECT domain,kind,entity_id,version,digest,ordinal,native_digest,gate_passed,gate_checks,dependency_count,gate_receipt
              FROM current_heads WHERE domain=? ORDER BY ordinal DESC,entity_id LIMIT ?""",(domain,limit+1)).fetchall()
            out=[]
            for d,kind,id_,v,dig,ordinal,native,passed,checks,deps,receipt_raw in rows:
                gate=load_json(receipt_raw)
                need(d==domain and kind=="rule" and token(id_) and version(v) and _digest(dig) and _digest(native) and passed is True and type(checks) is int and checks>0
                     and gate["candidate_digest"]==dig and content_digest(gate["inputs"])==gate["context_digest"])
                out.append({"domain":domain,"kind":"rule","id":id_,"version":v,"digest":dig,"native_digest":native,
                            "published_ordinal":_integer(ordinal),"gate_passed":True,"gate_checks":_integer(checks),"dependency_count":_integer(deps)})
            count=db.execute("SELECT count(*) FROM current_heads WHERE domain=?",(domain,)).fetchone()[0]
            groups[domain]={**_page(out,limit),"total":count,"unpublished_candidates":staged.get(domain,0)}
    return {"available":True,"backend":"postgres","authority":"current_published_k01_heads_not_runtime_activation","groups":groups}

def control_projection(root,dsn_string,identity,marker,*,limit=LIMIT):
    schema=HOSTS["control"][4]
    # The existing PG owner query works against the compatibility metadata
    # views, but never sees original table privileges or protected columns.
    report=control_results(root,dsn_string,limit=limit,observer_schema=schema)
    queue=report["queue"];recent=queue["recent"]["rows"]
    from .domains.rules import token,version
    from .stand_live_inspect import PUB_STATES,JOB_STATES
    with _pg_tx(dsn_string,schema,write=False) as db:
        db.execute("SET LOCAL statement_timeout TO '5000ms'")
        bound=db.execute("SELECT binding_id,digest FROM p2_control_binding").fetchone()
        need(bound is not None and tuple(bound)==(marker["binding_id"],content_digest(marker)))
        # Every staged/published rule row carries digest verification from the
        # exact authoritative PG transaction. No rule body is returned.
        recheck_available=db.execute("SELECT available FROM recheck_meta").fetchone()[0]
        rechecks=unavailable("not_provisioned")
        if recheck_available:
            need(db.execute("SELECT 1 FROM recheck_results WHERE integrity IS DISTINCT FROM TRUE LIMIT 1").fetchone() is None)
            states=dict(db.execute("SELECT state,count(*) FROM recheck_results GROUP BY state").fetchall())
            need(set(states)<={"reused_lexical","blocked","expired"})
            rechecks={"available":True,"states":{x:states.get(x,0) for x in ("reused_lexical","blocked","expired")}}
        for item in recent:
            oid=item["observation_id"];attempt=item["attempt"]
            candidate=db.execute("""SELECT task,rule_id,rule_version,codec,candidate_digest,integrity,tools,witness,handoffs,model_calls,tool_calls
                FROM candidate_results WHERE observation=? AND attempt=?""",(oid,attempt)).fetchone()
            item["candidate"]=None;item["publication"]=None;item["recheck"]=None
            if candidate:
                task,rid,ver,codec,dig,valid,tools,witness,handoffs,models,tool_calls=candidate
                need(valid is True and witness is True and _identifier(task) and token(rid) and version(ver) and _digest(dig))
                item["candidate"]={"state":"staged","task_id":_identifier(task),"native_digest":dig,
                    "rule":{"id":rid,"version":ver,"codec":_enum(codec,("json-object","ordered-kv","literal-template","component-graph"))},
                    "witness_verified":True,"trace":{"possible_handoffs":_integer(handoffs),"settled_calls":_integer(models),
                    "model_calls_recorded":_integer(models),"tool_calls_recorded":_integer(tool_calls)},
                    "tool_trace":_tool_trace({"witness_verified":True,"tools":tools})}
            publication=db.execute("SELECT state,integrity FROM publication_results WHERE observation=? AND attempt=?",(oid,attempt)).fetchone()
            if publication:
                need(publication[1] is True and publication[0] in PUB_STATES)
                item["publication"]={"state":publication[0],"capture_semantics_verified":False,"independent_controls_passed":False}
            recheck=db.execute("SELECT state,reason,overlay_id,rule_id,rule_version,native_digest,integrity FROM recheck_results WHERE observation=? AND attempt=?",(oid,attempt)).fetchone()
            if recheck:
                st,reason,oid,rid,v,dig,valid=recheck
                need(valid is True and st in ("reused_lexical","blocked","expired"))
                item["recheck"]={"state":st,"reason":_enum(reason,("native_current_provisional_match","native_recheck_ambiguous_or_unproven","recheck_deadline","occurrence.material_unavailable","occurrence.material_changed","occurrence.claim_stale","occurrence.inactive")),
                    "overlay_id":_digest(oid),"rule":({"id":rid,"version":v,"digest":dig} if token(rid) and version(v) and _digest(dig) else None),
                    "provider_handoffs":0,"capture_semantics_verified":False}
        pubs=dict(db.execute("SELECT state,count(*) FROM publication_results GROUP BY state").fetchall())
        need(all(p in PUB_STATES for p in pubs))
        count=db.execute("SELECT count(*) FROM candidate_results WHERE integrity").fetchone()[0]
        if db.execute("SELECT 1 FROM candidate_results WHERE integrity IS DISTINCT FROM TRUE LIMIT 1").fetchone():raise ValueError("candidate_integrity")
        head=db.execute("SELECT overlay_id,generation,export_state,integrity,rule_count,provisional_count FROM overlay_head").fetchone()
        if head:
            oid,generation,export,valid,n,provisional=head
            need(valid is True and _digest(oid) and type(generation) is int and generation>0 and export in ("pending","exported"))
            rows=db.execute("SELECT rule_id,rule_version,native_digest,codec,provisional FROM overlay_results ORDER BY rule_id LIMIT ?",(limit+1,)).fetchall()
            items=[]
            for rid,v,dig,codec,prov in rows:
                need(token(rid) and version(v) and _digest(dig) and type(prov) is bool)
                items.append({"id":rid,"version":v,"digest":dig,"codec":_enum(codec,("json-object","ordered-kv","literal-template","component-graph")),
                              "authority":"provisional_lexical" if prov else "parser_preview_only"})
            overlay={**_page(items,limit),"overlay_id":oid,"generation":generation,"runtime_export_receipt":export,
                     "includes_provisional":bool(provisional),"total":n,"authority":"parser_preview_only_not_full_runtime"}
        else:overlay=unavailable("no_active_overlay")
        observed,distinct,requested,started,reviewed,uncertain,agreed,disagreed,insufficient,review_integrity=db.execute("SELECT observed,distinct_samples,review_requests,started,reviewed,uncertain,agreed,disagreed,insufficient,integrity FROM review_evidence").fetchone()
        need(review_integrity is True)
        trace_available=db.execute("SELECT available FROM trace_meta").fetchone()[0]
        events=unavailable("not_provisioned")
        if trace_available:
            from .stand_owner_results import TOOL_NAMES,TOOL_STATES,FEEDBACK_CATEGORIES
            from .stand_observability import _REASON,_CALL
            from .contracts_schema import TASK_STATES
            # One bounded task-focused trace window; no raw model text/args.
            recent_tasks=[x["task_id"] for x in report["tasks"]["rows"] if x.get("task_id")][:10]
            event_rows=[]
            for task in recent_tasks:
                found=db.execute("""SELECT task,sequence,kind,action,tool_id,state,status,reason,feedback_category,blocking,integrity
                    FROM trace_events WHERE task=? ORDER BY sequence DESC LIMIT 10""",(task,)).fetchall()
                for tid,sequence,kind,action,tool,st,status,reason,category,blocking,integrity in found:
                    need(integrity is True and _identifier(tid)==task and _integer(sequence) is not None)
                    event_rows.append({"task_id":task,"sequence":sequence,"kind":_enum(kind,("task","call","decision","tool")),
                       "action":_enum(action,("tool","propose","finish","defer","invalid","stop","report_feedback","propose_requirement")) if action else None,
                       "tool":_enum(tool,TOOL_NAMES) if tool else None,
                       "state":_enum(st,(*TASK_STATES,*_CALL)) if st else None,"status":_enum(status,TOOL_STATES) if status else None,
                       "reason":_enum(reason,_REASON) if reason else None,
                       "feedback":_enum(category,FEEDBACK_CATEGORIES) if category else None,
                       "blocking":blocking if type(blocking) is bool else None})
            events=_page(event_rows,100)
        semantic=unavailable("postgres_semantic_release_lane_not_yet_provisioned")
        has_norm,has_tax=db.execute("SELECT normalization_available,taxonomy_available FROM draft_meta").fetchone()
        groups={owner:unavailable("not_provisioned") for owner in ("normalization","taxonomy","chain")}
        if has_norm:
            need(db.execute("SELECT 1 FROM normalization_drafts WHERE integrity IS DISTINCT FROM TRUE LIMIT 1").fetchone() is None)
            rows=db.execute("""SELECT proposer_task,draft_task,expires,state,reason,candidate_digest,native_parity,draft_applicable,observed_outcome
                    FROM normalization_drafts ORDER BY expires DESC,proposer_task LIMIT ?""",(limit+1,)).fetchall()
            drafts=[]
            for proposer,task,expires,st,reason,cd,parity,applicable,outcome in rows:
                need(_identifier(proposer) and _identifier(task) and _integer(expires) is not None and st in ("requested","started","drafted","insufficient","needs_reconcile"))
                drafts.append({"case_id":proposer,"task_id":task,"state":st,"reason":_enum(reason,("insufficient_evidence","native_parity_failed","task_unconfirmed","draft_not_applicable","owner_research_unconfirmed")) if reason else None,
                    "candidate_digest":_digest(cd),"native_parity":parity if type(parity) is bool else None,
                    "draft_applicable":applicable if type(applicable) is bool else None,
                    "native_preview_executed":True if parity is True else None,"matches_owner_catalog":None,"class_module_semantics_approved":None,
                    "observed_outcome":_enum(outcome,("normalized","normalization_error")) if outcome else None,
                    "release":None,"validation_passed":False,"blind_passed":False,"replay_completed":False,
                    "semantic_ground_truth_verified":False,"publication_authority":False,"activation_authority":False,"tool_trace":[]})
            groups["normalization"]=_page(drafts,limit)
        if has_tax:
            need(db.execute("SELECT 1 FROM taxonomy_drafts WHERE integrity IS DISTINCT FROM TRUE LIMIT 1").fetchone() is None)
            rows=db.execute("""SELECT proposer_task,draft_task,expires,state,reason,candidate_digest,native_parity,draft_applicable,observed_outcome,
                native_preview_executed,matches_owner_catalog,class_module_semantics_approved,proof_reason
                FROM taxonomy_drafts ORDER BY expires DESC,proposer_task LIMIT ?""",(limit+1,)).fetchall()
            drafts=[]
            for proposer,task,expires,st,reason,cd,parity,applicable,outcome,executed,match,approved,proof_reason in rows:
                need(_identifier(proposer) and _identifier(task) and _integer(expires) is not None and st in ("requested","started","drafted","proposed_unverified","insufficient","needs_reconcile"))
                if st in ("drafted","proposed_unverified"):need(approved is False and type(executed) is bool and type(match) is bool and type(parity) is bool)
                drafts.append({"case_id":proposer,"task_id":task,"state":st,"reason":_enum(proof_reason or reason,("insufficient_evidence","native_parity_failed","task_unconfirmed","draft_not_applicable","owner_research_unconfirmed","upstream_interface_incomplete")) if proof_reason or reason else None,
                    "candidate_digest":_digest(cd),"native_parity":parity if type(parity) is bool else None,
                    "draft_applicable":applicable if type(applicable) is bool else None,"native_preview_executed":executed if type(executed) is bool else None,
                    "matches_owner_catalog":match if type(match) is bool else None,"class_module_semantics_approved":approved if type(approved) is bool else None,
                    "observed_outcome":_enum(outcome,("classified","taxonomy_error")) if outcome else None,
                    "release":None,"validation_passed":False,"blind_passed":False,"replay_completed":False,
                    "semantic_ground_truth_verified":False,"publication_authority":False,"activation_authority":False,"tool_trace":[]})
            groups["taxonomy"]=_page(drafts,limit)
        if has_norm or has_tax:semantic={"available":True,"authority":"derived_draft_only_not_semantic_release","groups":groups}
    # Report PG publication and local runtime activation separately. A queued
    # observation, provisional parser or reviewer request is not a semantic rule.
    return {"available":True,"backend":"postgres_control","queue":{"available":True,"configured":True,
            "job_states":{x:queue["counts"].get(x,0) for x in (*JOB_STATES,"reused_lexical")},"candidate_states":{"staged":count},
            "publication_states":{x:pubs.get(x,0) for x in PUB_STATES},"recent":recent,"policy_revoked":queue["policy_revoked"],
            "queue_policy_recorded_not_expired":queue["queue_policy_recorded_not_expired"],"cursor":queue["cursor"],"rechecks":rechecks},
            "overlay":overlay,"calls":report["calls"],"tasks":report["tasks"],"feedback":report["feedback"],"trace_events":events,
            "review":{"available":observed is not None,"observed":observed,"distinct_samples":distinct,"review_requests":requested,
                      "started":started,"reviewed":reviewed,"needs_reconcile":uncertain,"agreed":agreed,"disagreed":disagreed,"insufficient":insufficient,
                      "authority":"observation_and_review_request_only_not_independent_controls"},
            "semantic":semantic}

def snapshot_body(identity,marker,k,at,results=None,reason=None):
    need(type(at) is int and at>=0 and ((results is not None and reason is None) or (results is None and reason in PHASES)))
    if results is not None:
        from .stand_pg_snapshot_shape import validate
        validate(results)
    body={"format":FORMAT,**identity,"binding_digest":content_digest(marker),"k01_binding_digest":content_digest(k),
          "observed_at_epoch":at,"expires_at_epoch":at+FRESH_SECONDS,"available":results is not None,
          "reason":reason,"results":results}
    return {**body,"digest":content_digest(body)}

def write_snapshot(root,value):
    root=_private_dir(Path(root));path=root/SNAPSHOT
    if os.path.lexists(path):
        fd=_owned_file(path,writable=False);os.close(fd)
    data=canonical_json(value);need(0<len(data)<=MAX_BYTES)
    temp=root/(".pg-owner-results-"+str(uuid4())+".tmp")
    try:
        fd=_owned_file(temp,create=True)
        with os.fdopen(fd,"wb") as file:file.write(data);file.flush();os.fsync(file.fileno())
        os.replace(temp,path)
        fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if os.path.lexists(temp):temp.unlink()

def publish_once(root,control_dsn,knowledge_dsn,*,clock=lambda:int(time.time()),verify=True):
    identity,marker,k=bindings(root)
    phase="control_projection"
    try:
        if verify:verify_role(control_dsn,"control")
        result=control_projection(root,control_dsn,identity,marker)
        phase="knowledge_projection"
        if verify:verify_role(knowledge_dsn,"knowledge")
        result["knowledge"]=knowledge_projection(knowledge_dsn,identity,k)
        phase="binding"
        need(bindings(root)==(identity,marker,k))
        value=snapshot_body(identity,marker,k,clock(),result)
    except Exception:
        # Never retain exception details or the last successful data on error.
        value=snapshot_body(identity,marker,k,clock(),reason=phase)
    write_snapshot(root,value)
    return value["available"]

def read_snapshot(root,expected_identity,*,clock=lambda:int(time.time())):
    """HTTP reader has no DSN/credentials; exact file, freshness and authority."""
    def fail(reason):return {"available":False,"reason":"pg_results_"+reason}
    try:identity,marker,k=bindings(root)
    except Exception:return fail("binding_unavailable")
    if identity!=expected_identity:return fail("identity_changed")
    try:
        path=Path(root)/SNAPSHOT
        if not os.path.lexists(path):return fail("initializing")
        value=_read_json(path,MAX_BYTES,private=True)
        fields={"format","scope","source","operator_id","binding_digest","k01_binding_digest","observed_at_epoch","expires_at_epoch","available","reason","results","digest"}
        need(type(value) is dict and set(value)==fields and value["format"]==FORMAT and
             content_digest({key:val for key,val in value.items() if key!="digest"})==value["digest"] and
             all(value[key]==val for key,val in identity.items()) and value["binding_digest"]==content_digest(marker) and
             value["k01_binding_digest"]==content_digest(k))
        at=clock();observed=value["observed_at_epoch"]
        need(type(at) is int and type(observed) is int and type(value["expires_at_epoch"]) is int and
             value["expires_at_epoch"]==observed+FRESH_SECONDS and observed<=at+2)
        if at>=value["expires_at_epoch"]:return fail("stale")
        if value["available"] is not True:
            need(value["available"] is False and value["results"] is None and value["reason"] in PHASES)
            return fail(value["reason"])
        need(value["reason"] is None and type(value["results"]) is dict and value["results"].get("backend")=="postgres_control")
        from .stand_pg_snapshot_shape import validate
        validate(value["results"])
        if bindings(root)!=(identity,marker,k):return fail("identity_changed")
        return {**value["results"],"observed_at_epoch":observed,"identity":identity,
                "consistency":"per_database_metadata_transactions_not_cross_database_atomic"}
    except Exception:return fail("integrity_failed")

def main(argv=None):
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument("action",choices=("setup","run","check"))
    a=p.parse_args(argv)
    try:
        identity,marker,k=bindings(ROOT)
        if a.action=="setup":
            for which in ("control","knowledge"):
                setup_role(dsn(which,"admin"),dsn(which,"migrate"),dsn(which,"observer"),which,identity,marker,k)
            print('{"observer_roles":"verified"}');return 0
        if a.action=="check":
            return 0 if read_snapshot(ROOT,identity).get("available") else 1
        control,knowledge=dsn("control","observer"),dsn("knowledge","observer")
        stop=Event()
        for sig in (signal.SIGTERM,signal.SIGINT):signal.signal(sig,lambda *_:stop.set())
        while not stop.is_set():
            publish_once(ROOT,control,knowledge)
            stop.wait(POLL_SECONDS)
        return 0
    except Exception:
        print('{"error":"pg_results.failed_closed"}');return 1
if __name__=="__main__":raise SystemExit(main())
