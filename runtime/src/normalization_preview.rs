//! Closed, diagnostic normalization preview for owner-provided, independently
//! verified captures. This is not a Bundle, parser, taxonomy or event output.
use super::*;

const FORMAT:&str="ares.ir.normalization-preview/1.0.0";

fn scope(v:&V)->Res<()> {
    let s:Scope=decode(v.clone())?;
    check([&s.installation_id,&s.tenant_id,&s.environment_id].iter().all(|x|UUID.is_match(x)),"preview.scope")
}

pub(super) struct NormalizationPreview { pub(super) parser:Parser, pub(super) normalizer:Norm, pub(super) scope:V }

impl NormalizationPreview {
    pub(super) fn load(v:V)->Res<Self> {
        check(shape(&v,&["format","scope","parser_preview","normalizer","artifact_digest"]),"preview.shape")?;
        check(v["format"]==FORMAT && serde_json_canonicalizer::to_vec(&v).map_err(|_|"preview.shape")?.len()<=256*1024,"preview.version_or_resource")?;
        scope(&v["scope"])?;
        let mut identity=v.clone();identity.as_object_mut().ok_or("preview.shape")?.remove("artifact_digest");
        check(v["artifact_digest"]==digest(&identity),"preview.digest")?;
        let mut parsed=load_preview_all(v["parser_preview"].clone())?;
        check(parsed.parsers.len()==1,"preview.parser_single")?;
        let p=parsed.parsers.pop().ok_or("preview.parser_single")?;
        let n:Norm=decode(v["normalizer"].clone())?;
        check(n.r.valid() && n.parser==p.r && n.r.id!=p.r.id &&
            parsed.components.iter().all(|x|x["ref"]["id"]!=n.r.id),"preview.normalizer_ref")?;
        // Reverse the exact lowering just as Bundle::load does. Digest pins
        // alone do not authorize a fabricated operation or type.
        let mut source=v["normalizer"].clone();
        let fields=source.as_object_mut().ok_or("preview.rule")?;
        fields.remove("ref").ok_or("rule.ref")?;
        fields.insert("format".into(),json!(if n.chain_policy.is_some(){"ares.normalization/1.1.0"}else{"ares.normalization/1.0.0"}));
        fields.insert("id".into(),json!(n.r.id));
        fields.insert("version".into(),json!(n.r.version));
        normalization_chain::validate_presence(fields)?;
        for f in fields.get_mut("fields").and_then(V::as_array_mut).ok_or("normalization.shape")? {
            let item=f.as_object_mut().ok_or("normalization.shape")?;
            check(item.contains_key("unit"),"rule.unit")?;
            item.remove("type").ok_or("normalization.field")?;
        }
        check(digest(&source)==n.r.digest,"rule.digest")?;
        validate_normalizer(&n,&p)?;
        if let Some(chain_scope)=normalization_chain::scope(&n){check(chain_scope==&v["scope"],"normalization.chain_scope")?;}
        Ok(Self{parser:p,normalizer:n,scope:v["scope"].clone()})
    }

    fn preview(&self,x:&V)->Res<V>{
        let p=&self.parser;
        let n=&self.normalizer;
        check(shape(x,&["scope","source","observation_id","stage"]),"preview.observation_shape")?;
        scope(&x["scope"])?;
        check(x["scope"]==self.scope && x["source"]==p.source &&
            x["observation_id"].as_str().is_some_and(|s|UUID.is_match(s)),"preview.observation_identity")?;
        let obs=&x["stage"];
        check(shape(obs,&["outcome","diagnostics","matched_parsers","parser","capture_schema","captures"])
            && obs["outcome"]=="unique_match" && obs["diagnostics"]==json!([])
            && obs["matched_parsers"]==json!([p.r]) && obs["parser"]==json!(p.r)
            && obs["capture_schema"]==p.capture_schema,"preview.parser_unconfirmed")?;
        let entries=obs["captures"].as_object().ok_or("preview.captures")?;
        check(entries.len()==p.captures.len(),"preview.captures")?;
        let mut caps=Caps::new();
        for c in &p.captures {
            let item=entries.get(&c.name).ok_or("preview.captures")?;
            let path=capture_path(p,&c.key)?;
            check(item["path"]==path,"preview.capture_path")?;
            let value=match item["state"].as_str(){
                Some("missing")=>{check(shape(item,&["state","path"])&&!c.required,"preview.capture_state")?;None},
                Some("present")=>{
                    check(shape(item,&["state","path","value"]) &&
                        (item["value"].is_null()||item["value"].is_boolean()||item["value"].is_i64()||item["value"].is_u64()||
                         item["value"].as_str().is_some_and(|v|v.len()<=MAX_INPUT)),"preview.capture_state")?;
                    Some(item["value"].clone())
                },
                _=>return Err("preview.capture_state")
            };
            caps.insert(c.name.as_str(),(value,path));
        }
        let (vals,line,diagnostics,failed)=normalize_captures(p,n,&caps)?;
        let values:Map<String,V>=n.fields.iter().filter_map(|f|vals.get(f.name.as_str()).map(|value|
            (f.name.clone(),json!({"value":value,"type":f.typ,"unit":f.unit,"lineage":line[f.name.as_str()]})))).collect();
        Ok(json!({"outcome":if failed{"normalization_error"}else{"normalized"},"diagnostics":diagnostics,
            "normalization":n.r,"values":values}))
    }
}

pub(super) fn evaluate(artifact:V,rows:V)->Res<V>{
    let preview=NormalizationPreview::load(artifact)?;
    let inputs=rows.as_array().ok_or("preview.inputs")?;
    check(!inputs.is_empty()&&inputs.len()<=256,"input.batch_limit")?;
    let mut output=vec![];
    let mut bytes=2usize;
    for x in inputs {
        let r=preview.preview(x)?;
        let n=serde_json_canonicalizer::to_vec(&r).map_err(|_|"preview.response_resource")?.len();
        bytes=bytes.checked_add(n+usize::from(!output.is_empty())).ok_or("preview.response_resource")?;
        check(bytes as u64<=MAX_FILE,"preview.response_resource")?;
        output.push(r);
    }
    Ok(V::Array(output))
}
