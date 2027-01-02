//! Closed diagnostic taxonomy execution against independently supplied typed
//! normalization stages. Never constructs a bundle, event, or release receipt.
use super::*;

const FORMAT:&str="ares.ir.taxonomy-preview/1.0.0";
const REASONS:[&str;9]=["resource","missing","empty","null","type","range","invalid","unknown_enum","timestamp_context_or_format"];

struct TaxonomyPreview { artifact:Artifact, scope:V }

fn verify_rule(v:&V,rule_ref:&Ref,format:&str)->Res<()> {
    check(rule_ref.valid(),"rule.ref")?;
    let mut source=v.clone(); let r=source.as_object_mut().ok_or("preview.rule")?;
    r.remove("ref").ok_or("rule.ref")?;
    r.insert("format".into(),json!(format));
    r.insert("id".into(),json!(rule_ref.id));
    r.insert("version".into(),json!(rule_ref.version));
    check(digest(&source)==rule_ref.digest,"rule.digest")
}

impl TaxonomyPreview {
    fn load(v:V)->Res<Self> {
        check(shape(&v,&["format","scope","normalization_preview","taxonomies","module_definitions","artifact_digest"]),"preview.shape")?;
        check(v["format"]==FORMAT && serde_json_canonicalizer::to_vec(&v).map_err(|_|"preview.shape")?.len()<=256*1024,"preview.version_or_resource")?;
        let mut identity=v.clone();identity.as_object_mut().ok_or("preview.shape")?.remove("artifact_digest");
        check(v["artifact_digest"]==digest(&identity),"preview.digest")?;
        let n=normalization_preview::NormalizationPreview::load(v["normalization_preview"].clone())?;
        check(n.scope==v["scope"],"preview.scope")?;
        let ns=vec![n.normalizer];let ps=vec![n.parser];
        let ts:Vec<Tax>=decode(v["taxonomies"].clone())?;
        let defs:Vec<ModuleDefinition>=decode(v["module_definitions"].clone())?;
        check(size(ts.len())&&defs.len()<=32,"rule.limit")?;
        let multi=ts.iter().any(|t|t.modules.is_some());
        for (row,t) in v["taxonomies"].as_array().ok_or("preview.shape")?.iter().zip(&ts) {
            let shape=row.as_object().ok_or("preview.shape")?;
            check(matches!((shape.get("module"),shape.get("modules")),(Some(V::Object(_)),None)|(None,Some(V::Array(_)))),"taxonomy.module_shape")?;
            if let Some(module)=shape.get("module") {
                for f in module["fields"].as_array().ok_or("taxonomy.shape")? {check(f.get("unit").is_some(),"rule.unit")?;}
            }
            verify_rule(row,&t.r,if t.modules.is_some(){TAXONOMY_MULTI_FORMAT}else{"ares.taxonomy/1.0.0"})?;
        }
        for (row,d) in v["module_definitions"].as_array().ok_or("preview.shape")?.iter().zip(&defs) {
            for slot in row["slots"].as_array().ok_or("module.shape")? {check(slot.get("unit").is_some(),"module.unit")?;}
            verify_rule(row,&d.r,MODULE_FORMAT)?;
        }
        check(multi==!defs.is_empty(),"module.definitions_presence")?;
        let parser_art=&v["normalization_preview"]["parser_preview"];
        let components=parser_art.get("parser_components").map(|x|decode(x.clone())).transpose()?;
        let artifact=Artifact{parsers:ps,normalizers:ns,taxonomies:ts,module_definitions:if multi{Some(defs)}else{None},
            parser_components:components,parser_graph_dispatch:parser_art.get("parser_graph_dispatch").cloned()};
        // Reuse the full compiler's exact type/dependency/module validation.
        // No Bundle manifest, examples or acceptance are created.
        artifact.validate()?;
        Ok(Self{artifact,scope:n.scope})
    }

    fn preview(&self,x:&V)->Res<V> {
        let p=&self.artifact.parsers[0];let n=&self.artifact.normalizers[0];
        check(shape(x,&["scope","source","observation_id","stage"]),"preview.observation_shape")?;
        check(x["scope"]==self.scope && x["source"]==p.source && x["observation_id"].as_str().is_some_and(|s|UUID.is_match(s)),"preview.observation_identity")?;
        let stage=&x["stage"];
        check(shape(stage,&["outcome","diagnostics","normalization","values"]) && stage["outcome"]=="normalized" && stage["normalization"]==json!(n.r),"preview.normalization_unconfirmed")?;
        let input=stage["values"].as_object().ok_or("preview.values")?;
        check(input.len()<=n.fields.len(),"preview.values")?;
        let ds:Vec<String>=decode(stage["diagnostics"].clone())?;
        let mut diags=ds.iter();let mut vals=BTreeMap::new();let mut lines=BTreeMap::new();
        for f in &n.fields {
            let c=p.captures.iter().find(|c|c.name==f.capture).ok_or("preview.capture")?;
            if let Some(row)=input.get(&f.name) {
                check(shape(row,&["value","type","unit","lineage"]) && row["type"]==f.typ && row["unit"]==json!(f.unit) && typed_module_value(&f.typ,&row["value"]),"preview.value_type")?;
                if let Some(value)=row["value"].as_str(){check(value.len()<=normalization_chain::output_byte_limit(n),"preview.value_resource")?;}
                if let Some(max)=f.operation.metadata()?.maximum {check(row["value"].as_u64().is_some_and(|v|v<=max),"preview.value_range")?;}
                if f.operation==Op::Enum {check(f.mapping.values().any(|v|row["value"]==*v),"preview.value_enum")?;}
                let mut origin=json!({"parser":p.r,"capture":f.capture,"path":capture_path(p,&c.key)?,"normalization":n.r,"operation":f.operation.name()});
                if n.chain_policy.is_some(){origin["chain"]=normalization_chain::lineage(n,f)?;}
                check(row["lineage"]==origin,"preview.value_lineage")?;
                vals.insert(f.name.as_str(),row["value"].clone());lines.insert(f.name.as_str(),origin);
            } else {
                check(!f.required,"preview.required_value")?;
                let prefix=format!("normalization.{}.",f.name);
                let reason=diags.next().and_then(|d|d.strip_prefix(&prefix)).ok_or("preview.diagnostics")?;
                check(REASONS.contains(&reason) && (reason!="missing"||!c.required),"preview.diagnostics")?;
            }
        }
        check(vals.len()==input.len() && diags.next().is_none(),"preview.values_or_diagnostics")?;
        let matches:Vec<_>=self.artifact.taxonomies.iter().filter(|t|vals.get(t.condition.field.as_str()).and_then(V::as_str)==Some(&t.condition.equals)).collect();
        let reject=|reason:&str|json!({"outcome":"taxonomy_error","diagnostics":[reason]});
        let t=match matches.as_slice(){[]=>return Ok(reject("taxonomy.no_class")),[t]=>*t,_=>return Ok(reject("taxonomy.multiple_classes"))};
        if t.core.pairs().iter().any(|(_,f)|!vals.contains_key(f)) || t.module.as_ref().is_some_and(|m|m.fields.iter().any(|f|f.required&&!vals.contains_key(f.field.as_str()))) {
            return Ok(reject("taxonomy.missing_capability"));
        }
        let l=|field:&str|{let mut o=lines[field].clone();o["taxonomy"]=json!(t.r);o};
        let mut core=Map::new();let mut lineage=Map::new();
        core.insert("class".into(),json!(t.class_id));lineage.insert("core.class".into(),l(&t.condition.field));
        for (k,f) in t.core.pairs(){core.insert(k.into(),vals[f].clone());lineage.insert(format!("core.{k}"),l(f));}
        let module_or_modules=if let Some(m)=&t.module {
            let mut fields=Map::new();
            for f in &m.fields {if let Some(v)=vals.get(f.field.as_str()){fields.insert(f.name.clone(),v.clone());lineage.insert(format!("module.{}",f.name),l(&f.field));}}
            ("module",json!({"id":m.id,"version":m.version,"fields":fields}))
        } else {
            match module_rows(t,self.artifact.module_definitions.as_deref().ok_or("module.definitions_presence")?,&vals,&mut lineage,l,&ds) {
                Ok(rows)=>("modules",json!(rows)),Err(reason)=>return Ok(reject(reason)),
            }
        };
        let mut out=json!({"outcome":"classified","diagnostics":[],"core":core,"class_version":t.class_version,"taxonomy":t.r,"lineage":lineage});
        out[module_or_modules.0]=module_or_modules.1;Ok(out)
    }
}

pub(super) fn evaluate(artifact:V,rows:V)->Res<V> {
    let preview=TaxonomyPreview::load(artifact)?;
    let inputs=rows.as_array().ok_or("preview.inputs")?;
    check(!inputs.is_empty()&&inputs.len()<=256,"input.batch_limit")?;
    let mut output=vec![];let mut bytes=2usize;
    for x in inputs {
        let r=preview.preview(x)?;
        let n=serde_json_canonicalizer::to_vec(&r).map_err(|_|"preview.response_resource")?.len();
        bytes=bytes.checked_add(n+usize::from(!output.is_empty())).ok_or("preview.response_resource")?;
        check(bytes as u64<=MAX_FILE,"preview.response_resource")?;output.push(r);
    }
    Ok(V::Array(output))
}
