//! Closed linear native composition using the actual existing transform executor.
use super::{check,decode,shape,Ref,Norm,Field,Op,Scope,UUID,TOKEN,MAX_INPUT,Res,V,transform,transform_op,fixed_offset};
use serde::{Deserialize,Serialize};
use serde_json::{json,Map};
use std::collections::BTreeMap;

#[derive(Debug,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    max_steps: usize, max_total_steps: usize, max_intermediate_utf8_bytes: usize,
}
#[derive(Debug,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CatalogPin { format:String, digest:String }
#[derive(Debug,Deserialize,Serialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct AssetRef {
    scope:V, domain:String, kind:String, id:String, version:String, digest:String,
}
impl AssetRef {
    fn valid(&self,kind:&str)->Res<()> {
        let s:Scope=decode(self.scope.clone())?;
        check(self.domain=="normalization" && self.kind==kind
            && Ref{id:self.id.clone(),version:self.version.clone(),digest:self.digest.clone()}.valid()
            && [&s.installation_id,&s.tenant_id,&s.environment_id].iter().all(|x|UUID.is_match(x)),"normalization.chain_pin")
    }
}
#[derive(Debug,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Step {
    transform:AssetRef, dictionary:Option<AssetRef>, operation:Op, mapping:BTreeMap<String,String>,
}
pub(crate) fn validate_presence(r:&Map<String,V>)->Res<()> {
    let present=r.contains_key("chain_policy");
    check(present==r.contains_key("primitive_catalog") && (!present ||
            (r["chain_policy"].is_object()&&r["primitive_catalog"].is_object())),"normalization.chain_shape")?;
    for f in r["fields"].as_array().ok_or("normalization.chain_shape")? {
        check(present==f.get("steps").is_some(),"normalization.chain_shape")?;
        if present {
            for s in f["steps"].as_array().ok_or("normalization.chain_shape")? {
                check(shape(s,&["transform","dictionary","operation","mapping"]),"normalization.chain_shape")?;
            }
        }
    }
    Ok(())
}
pub(crate) fn scope(n:&Norm)->Option<&V> {
    n.fields.first()?.steps.as_ref()?.first().map(|s|&s.transform.scope)
}
// A typed downstream diagnostic stage must preserve the same terminal bound.
pub(crate) fn output_byte_limit(n:&Norm)->usize {
    n.chain_policy.as_ref().map_or(MAX_INPUT,|p|p.max_intermediate_utf8_bytes)
}
fn mapping(op:&Op,m:&BTreeMap<String,String>)->Res<()> {
    let p=op.metadata()?;
    check(match p.parameters.as_str(){
        "exact-dictionary"=>(1..=p.max_entries.ok_or("normalization.primitive_manifest")?).contains(&m.len())
                 && m.iter().all(|(k,v)|!k.is_empty()&&k.chars().count()<=p.max_key_characters.unwrap_or(0)&&TOKEN.is_match(v)),
        "fixed-utc-offset"=>m.len()==1&&m.get("offset").and_then(|x|fixed_offset(x)).is_some(),
        "none"=>m.is_empty(),_=>false
    },"normalization.chain_mapping")
}
pub(crate) fn validate(n:&Norm)->Res<()> {
    let Some(p)=&n.chain_policy else {
        return check(n.primitive_catalog.is_none()&&n.fields.iter().all(|f|f.steps.is_none()),"normalization.chain_shape");
    };
    let catalog=n.primitive_catalog.as_ref().ok_or("normalization.chain_catalog")?;
    check(catalog.format=="ares.normalization.primitives/1.0.0" && catalog.digest==super::normalization_primitives::pin_digest()?,
        "normalization.chain_catalog")?;
    check(p.max_steps>=1&&p.max_steps<=p.max_total_steps&&p.max_total_steps<=32
        && (1..=MAX_INPUT).contains(&p.max_intermediate_utf8_bytes),"normalization.chain_resource_policy")?;
    let scope=scope(n).ok_or("normalization.chain_scope")?;
    let mut total=0usize;let mut composed=false;
    let mut pins:BTreeMap<(&str,&str),&AssetRef>=BTreeMap::new();
    let mut transforms:BTreeMap<&str,&Step>=BTreeMap::new();
    let mut dictionaries:BTreeMap<&str,&BTreeMap<String,String>>=BTreeMap::new();
    for f in &n.fields {
        let steps=f.steps.as_ref().ok_or("normalization.chain_shape")?;
        check((1..=p.max_steps).contains(&steps.len()),"normalization.chain_resource")?;
        total=total.checked_add(steps.len()).ok_or("normalization.chain_resource")?;composed|=steps.len()>1;
        check(total<=p.max_total_steps,"normalization.chain_resource")?;
        let mut previous=("string",None);
        for st in steps {
            st.transform.valid("component")?;
            let meta=st.operation.metadata()?;
            check(previous==("string",None),"normalization.chain_type_mismatch")?;
            previous=(meta.output_type.as_str(),meta.unit.as_deref());
            mapping(&st.operation,&st.mapping)?;
            if meta.parameters=="exact-dictionary" {st.dictionary.as_ref().ok_or("normalization.chain_pin")?.valid("dictionary")?;}
            else {check(st.dictionary.is_none(),"normalization.chain_pin")?;}
            if let Some(old)=transforms.insert(&st.transform.digest,st){
                check(old.operation==st.operation && old.mapping==st.mapping && old.dictionary==st.dictionary,"normalization.chain_conflict")?;
            }
            if let Some(d)=&st.dictionary {
                if let Some(old)=dictionaries.insert(&d.digest,&st.mapping){check(old==&st.mapping,"normalization.chain_conflict")?;}
            }
            for a in std::iter::once(&st.transform).chain(st.dictionary.iter()) {
                check(&a.scope==scope,"normalization.chain_scope")?;
                if let Some(old)=pins.insert((&a.kind,&a.id),a){check(old==a,"normalization.chain_conflict")?;}
            }
        }
        let last=steps.last().ok_or("normalization.chain_terminal")?;
        check(f.operation==last.operation && f.mapping==last.mapping && f.unit.as_deref()==previous.1,
            "normalization.chain_terminal")?;
    }
    check(composed,"normalization.chain_resource")
}
pub(crate) fn execute(n:&Norm,f:&Field,input:&V)->Res<V> {
    let Some(p)=&n.chain_policy else {return transform(input,f);};
    let steps=f.steps.as_ref().ok_or("normalization.chain_shape")?;
    let mut value=input.clone();
    for s in steps {
        if value.as_str().is_some_and(|v|v.len()>p.max_intermediate_utf8_bytes){return Err("resource");}
        value=transform_op(&value,&s.operation,&s.mapping)?;
        if value.as_str().is_some_and(|v|v.len()>p.max_intermediate_utf8_bytes){return Err("resource");}
    }
    Ok(value)
}
pub(crate) fn lineage(n:&Norm,f:&Field)->Res<V> {
    let steps=f.steps.as_ref().ok_or("normalization.chain_shape")?.iter().map(|s|json!({
        "transform":s.transform,"dictionary":s.dictionary,"operation":s.operation.name()})).collect::<Vec<_>>();
    Ok(json!({"catalog":n.primitive_catalog.as_ref().ok_or("normalization.chain_catalog")?,"steps":steps}))
}
