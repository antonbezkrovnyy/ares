//! Closed graph parser. Exact definition refs, independently checked source
//! shape and owner resource policy. No arbitrary regex or generated code.
use super::{check, decode, strict, shape, Ref, Parser, Codec, Res, V, Obj, TOKEN, MAX_INPUT, MAX_INT};
use serde::Deserialize;
use serde_json::{json, Map};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

pub(super) const EXTENSION:&str="1.2.0";
pub(super) const FORMAT:&str="ares.parser/1.1.0";
pub(super) const COMPONENT_FORMAT:&str="ares.parser.component/1.0.0";
const INVALID:&str="parser.graph.contract";
const NOMATCH:&str="parser.graph.component_no_match";
const AMBIGUOUS:&str="parser.graph.component_ambiguous";
const CODEC:&str="parser.graph.codec_no_match";
type Maybe=Option<V>;

fn arr(v:&V)->Res<&Vec<V>>{v.as_array().ok_or(INVALID)}
fn st(v:&V)->Res<&str>{v.as_str().ok_or(INVALID)}
fn num(v:&V,lo:u64,hi:u64)->Res<usize>{
    let n=v.as_u64().ok_or(INVALID)?;check((lo..=hi).contains(&n)&&n<=usize::MAX as u64,INVALID)?;Ok(n as usize)
}
fn obj(v:&V,k:&[&str])->Res<()> {check(shape(v,k),INVALID)}
fn text(v:&V,empty:bool)->Res<&str>{let s=st(v)?;check(empty||!s.is_empty(),INVALID)?;Ok(s)}
fn rows(v:&V,lo:usize,hi:usize)->Res<&Vec<V>>{let a=arr(v)?;check((lo..=hi).contains(&a.len()),INVALID)?;Ok(a)}
fn name(v:&V)->Res<&str>{let s=st(v)?;check(TOKEN.is_match(s),INVALID)?;Ok(s)}
fn names<'a>(xs:impl Iterator<Item=&'a V>,ordered:bool)->Res<()>{
    let mut seen=BTreeSet::new();let mut previous=None;
    for x in xs{let s=name(x)?;check(seen.insert(s)&&(!ordered||previous.is_none_or(|p|p<s)),INVALID)?;previous=Some(s);}
    Ok(())
}
fn ref_value(v:&V)->Res<Ref>{let r:Ref=decode(v.clone())?;check(shape(v,&["id","version","digest"])&&r.valid(),"parser.graph.reference")?;Ok(r)}
fn scalar(v:&V)->bool { !v.is_object()&&!v.is_array() && (!v.is_number()||v.as_i64().is_some_and(|n|n.unsigned_abs()<=MAX_INT)) }
fn wire(v:&V)->Res<usize>{let b=serde_json_canonicalizer::to_vec(v).map_err(|_|INVALID)?;check(b.len()<=128*1024,INVALID)?;Ok(b.len())}
fn bytes(v:&V)->Res<usize>{Ok(serde_json_canonicalizer::to_vec(v).map_err(|_|INVALID)?.len())}
fn char_ascii(v:&V)->Res<char>{let s=st(v)?;check(s.len()==1&&s.as_bytes()[0]>0&&s.is_ascii()&&s!="\r"&&s!="\n",INVALID)?;Ok(s.chars().next().unwrap())}

#[derive(Debug,Clone,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Limits{
    max_input_bytes:u64,max_components:u64,max_layers:u64,max_depth:u64,max_items:u64,
    max_value_bytes:u64,max_component_visits:u64,max_work:u64,max_trace_rows:u64,max_trace_bytes:u64,
}
impl Limits{
    fn valid(&self)->Res<()> {
        check([self.max_input_bytes,self.max_components,self.max_layers,self.max_depth,self.max_items,self.max_value_bytes,
          self.max_component_visits,self.max_work,self.max_trace_rows,self.max_trace_bytes].iter().all(|n|(1..=MAX_INT).contains(n))
            && self.max_input_bytes<=MAX_INPUT as u64 && self.max_depth<=64
            && self.max_value_bytes<=8*1024*1024 && self.max_trace_bytes<=8*1024*1024,INVALID)
    }
}
#[derive(Default)]
struct Meter{
    work:u64,component_visits:u64,layers:u64,items:u64,value_bytes:u64,trace_rows:u64,trace_bytes:u64,trace:Vec<V>,
}
fn add(v:&mut u64,n:u64,max:u64,err:&'static str)->Res<()>{
    let total=v.checked_add(n).ok_or(err)?;check(total<=max,err)?;*v=total;Ok(())
}
impl Meter{
    fn charge(&mut self,n:usize,p:&Limits)->Res<()>{add(&mut self.work,n as u64,p.max_work,"parser.graph.resource.work")}
    fn visit(&mut self,p:&Limits)->Res<()>{add(&mut self.component_visits,1,p.max_component_visits,"parser.graph.resource.component_visits")}
    fn layer(&mut self,p:&Limits)->Res<()>{add(&mut self.layers,1,p.max_layers,"parser.graph.resource.layers")}
    fn item(&mut self,p:&Limits)->Res<()>{add(&mut self.items,1,p.max_items,"parser.graph.resource.items")}
    fn value(&mut self,v:&V,p:&Limits)->Res<()>{
        fn walk(m:&mut Meter,v:&V,p:&Limits,d:u64)->Res<()>{
            check(d<=p.max_depth,"parser.graph.resource.depth")?;m.item(p)?;
            if let Some(o)=v.as_object(){for x in o.values(){m.item(p)?;walk(m,x,p,d+1)?;}}
            if let Some(a)=v.as_array(){for x in a{walk(m,x,p,d+1)?;}}
            Ok(())
        }
        walk(self,v,p,0)?;let n=bytes(v)?;add(&mut self.value_bytes,n as u64,p.max_value_bytes,"parser.graph.resource.value_bytes")?;
        self.charge(n,p)
    }
    fn row(&mut self,v:V,p:&Limits)->Res<()>{
        let n=bytes(&v)? as u64;
        check(self.trace_rows<p.max_trace_rows,"parser.graph.resource.trace_rows")?;
        check(self.trace_bytes.saturating_add(n)<=p.max_trace_bytes,"parser.graph.resource.trace_bytes")?;
        self.trace_rows+=1;self.trace_bytes+=n;self.trace.push(v);Ok(())
    }
    fn usage(&self)->V{json!({"work":self.work,"component_visits":self.component_visits,"layers":self.layers,"items":self.items,
      "value_bytes":self.value_bytes,"trace_rows":self.trace_rows,"trace_bytes":self.trace_bytes})}
}
fn ranges(v:&V,p:&Limits)->Res<()>{
    let mut last=None;
    for r in rows(v,1,p.max_items as usize)? {
        let a=rows(r,2,2)?;let lo=num(&a[0],0,127)?;let hi=num(&a[1],lo as u64,127)?;
        check(last.is_none_or(|x|x<lo),INVALID)?;last=Some(hi);
    }Ok(())
}
fn regular_shape(n:&V,p:&Limits,d:u64)->Res<()>{
    check(d<=p.max_depth,INVALID)?;
    match st(&n["op"])?{
        "class"=>{obj(n,&["op","ranges"])?;ranges(&n["ranges"],p)?;}
        "literal"=>{obj(n,&["op","value"])?;text(&n["value"],false)?;}
        "seq"|"alt"=>{obj(n,&["op","items"])?;for v in rows(&n["items"],1,p.max_items as usize)?{regular_shape(v,p,d+1)?;}}
        "repeat"=>{obj(n,&["op","min","max","node"])?;let a=num(&n["min"],0,p.max_items)?;num(&n["max"],a as u64,p.max_items)?;regular_shape(&n["node"],p,d+1)?;}
        _=>return Err(INVALID),
    }Ok(())
}
fn atom_shape(a:&V,p:&Limits)->Res<()>{
    match st(&a["kind"])?{
        "token"|"uint"|"ipv4"|"ipv6"|"hex"|"text"=>obj(a,&["kind"])?,
        "words"=>{obj(a,&["kind","count"])?;num(&a["count"],1,p.max_items)?;}
        "ascii-class"=>{obj(a,&["kind","ranges","min","max"])?;ranges(&a["ranges"],p)?;let lo=num(&a["min"],0,p.max_input_bytes)?;num(&a["max"],lo as u64,p.max_input_bytes)?;}
        "regular"=>{obj(a,&["kind","expression"])?;regular_shape(&a["expression"],p,1)?;}
        _=>return Err(INVALID),
    }Ok(())
}
fn definition_shape(d:&V,p:&Limits)->Res<()>{
    let fields=match st(&d["kind"])?{"literal"=>"values","atom"=>"matcher","composite"=>"expression",_=>return Err(INVALID)};
    obj(d,&["ref","description","kind",fields])?;ref_value(&d["ref"])?;
    let desc=text(&d["description"],false)?;check(desc.chars().count()<=512&&!desc.trim().is_empty()&&!desc.chars().any(|c|(c as u32)<32||c as u32==127),INVALID)?;
    match st(&d["kind"])?{
        "literal"=>{
            let mut prev=None;for v in rows(&d["values"],1,p.max_items as usize)?{let s=text(v,false)?;check(s.len()<=p.max_input_bytes as usize&&prev.is_none_or(|x|x<s),INVALID)?;prev=Some(s);}
        }
        "atom"=>atom_shape(&d["matcher"],p)?,
        _=>{
            let e=&d["expression"];match st(&e["kind"])?{
                "sequence"=>{
                    obj(e,&["kind","parts"])?;let parts=rows(&e["parts"],1,p.max_items as usize)?;
                    names(parts.iter().map(|a|&a["id"]),false)?;
                    for (i,a) in parts.iter().enumerate(){
                        obj(a,&["id","component_ref","take"])?;ref_value(&a["component_ref"])?;
                        let t=&a["take"];match st(&t["kind"])?{
                            "literal"=>obj(t,&["kind"])?,
                            "rest"=>{obj(t,&["kind"])?;check(i+1==parts.len(),INVALID)?;}
                            "until"=>{obj(t,&["kind","delimiter_ref"])?;ref_value(&t["delimiter_ref"])?;}
                            "words"|"bytes"=>{obj(t,&["kind","count"])?;num(&t["count"],1,p.max_input_bytes)?;}
                            _=>return Err(INVALID),
                        }
                    }
                }
                "choice"=>{obj(e,&["kind","alternatives"])?;let a=rows(&e["alternatives"],1,p.max_items as usize)?;
                    names(a.iter().map(|a|&a["id"]),false)?;for a in a{obj(a,&["id","component_ref"])?;ref_value(&a["component_ref"])?;}}
                "optional"=>{obj(e,&["kind","component_ref"])?;ref_value(&e["component_ref"])?;}
                "repeat"=>{obj(e,&["kind","component_ref","separator_ref","min","max"])?;ref_value(&e["component_ref"])?;ref_value(&e["separator_ref"])?;
                    let lo=num(&e["min"],0,p.max_items)?;num(&e["max"],lo as u64,p.max_items)?;}
                _=>return Err(INVALID),
            }
        }
    }Ok(())
}
fn deps(d:&V)->Res<Vec<&V>>{
    if d["kind"]!="composite"{return Ok(vec![])}
    let e=&d["expression"];let mut out=vec![];
    match st(&e["kind"])?{
        "sequence"=>for a in arr(&e["parts"])?{out.push(&a["component_ref"]);if a["take"]["kind"]=="until"{out.push(&a["take"]["delimiter_ref"]);}},
        "choice"=>for a in arr(&e["alternatives"])?{out.push(&a["component_ref"]);},
        "repeat"=>{out.push(&e["component_ref"]);out.push(&e["separator_ref"]);},
        "optional"=>out.push(&e["component_ref"]),
        _=>return Err(INVALID),
    }Ok(out)
}
fn pointer(s:&V,p:&Limits)->Res<()>{
    let s=st(s)?;check((s.is_empty()||s.starts_with('/'))&&s.len()<=p.max_input_bytes as usize,INVALID)?;
    let mut it=s.bytes();while let Some(c)=it.next(){if c==b'~'{check(matches!(it.next(),Some(b'0'|b'1')),INVALID)?;}}Ok(())
}
fn pick<'a>(v:&'a V,ptr:&str)->Option<&'a V>{
    if ptr.is_empty(){return Some(v)}
    let mut value=v;
    for segment in ptr.strip_prefix('/')?.split('/'){
        let key=segment.replace("~1","/").replace("~0","~");
        if let Some(map)=value.as_object(){value=map.get(&key)?;}
        else if let Some(a)=value.as_array(){
            if key.is_empty()||!key.bytes().all(|b|b.is_ascii_digit())||(key.len()>1&&key.starts_with('0')){return None}
            value=a.get(key.parse::<usize>().ok()?)?;
        }else{return None}
    }Some(value)
}
fn operation(op:&V,p:&Limits)->Res<()>{
    match st(&op["kind"])?{
        "component"=>{obj(op,&["kind","component_ref"])?;ref_value(&op["component_ref"])?;}
        "json"=>{obj(op,&["kind","root"])?;check(matches!(st(&op["root"])?,"object"|"array"),INVALID)?;}
        "csv"=>{obj(op,&["kind","delimiter","quote","columns"])?;check(char_ascii(&op["delimiter"])?!=char_ascii(&op["quote"])?,INVALID)?;
            names(rows(&op["columns"],1,p.max_items as usize)?.iter(),false)?;}
        "kv"=>{obj(op,&["kind","separator","assignment","quote"])?;let s=char_ascii(&op["separator"])?;let a=char_ascii(&op["assignment"])?;
            check(s!=a,INVALID)?;if !op["quote"].is_null(){let q=char_ascii(&op["quote"])?;check(q!=s&&q!=a&&q!='\\',INVALID)?;}}
        "cef"=>obj(op,&["kind"])?,
        _=>return Err(INVALID),
    }Ok(())
}
fn graph_parts(p:&Parser)->Res<(&V,&Limits)>{
    Ok((p.graph.as_ref().ok_or(INVALID)?,p.execution_limits.as_ref().ok_or(INVALID)?))
}
pub(super) fn validate_parser(p:&Parser)->Res<()>{
    let (g,limits)=graph_parts(p)?;limits.valid()?;wire(g)?;
    check(p.template.is_none()&&p.discriminators.is_empty()&&(p.max_bytes as u64)<=limits.max_input_bytes,INVALID)?;
    obj(g,&["layers","exports","selectors","unmapped"])?;check(g["unmapped"]=="allow",INVALID)?;
    let layers=rows(&g["layers"],1,limits.max_layers as usize)?;
    names(layers.iter().map(|l|&l["id"]),false)?;let mut depth=BTreeMap::new();
    for (i,l) in layers.iter().enumerate(){
        obj(l,&["id","source","operation"])?;let id=name(&l["id"])?;let s=&l["source"];
        let d=if i==0{obj(s,&["kind"])?;check(s["kind"]=="raw",INVALID)?;1u64}else{
            obj(s,&["kind","layer","pointer"])?;check(s["kind"]=="layer",INVALID)?;pointer(&s["pointer"],limits)?;
            1+*depth.get(st(&s["layer"])?).ok_or(INVALID)?
        };
        check(d<=limits.max_depth,INVALID)?;depth.insert(id,d);operation(&l["operation"],limits)?;
    }
    let exports=rows(&g["exports"],1,limits.max_items as usize)?;
    names(exports.iter().map(|x|&x["key"]),true)?;
    check(exports.len()==p.captures.len()&&exports.iter().all(|x|p.captures.iter().any(|c|x["key"]==c.key)),INVALID)?;
    for x in exports{obj(x,&["key","layer","pointer"])?;check(depth.contains_key(st(&x["layer"])?),INVALID)?;pointer(&x["pointer"],limits)?;}
    let mut prev=None;
    for x in rows(&g["selectors"],0,limits.max_items as usize)?{
        obj(x,&["layer","pointer","value"])?;let l=st(&x["layer"])?;let ptr=st(&x["pointer"])?;
        check(depth.contains_key(l)&&scalar(&x["value"]),INVALID)?;pointer(&x["pointer"],limits)?;
        check(prev.is_none_or(|y|y<(l,ptr)),INVALID)?;prev=Some((l,ptr));
    }Ok(())
}
fn roots(p:&Parser)->Res<Vec<&V>>{let(g,_)=graph_parts(p)?;Ok(arr(&g["layers"])?.iter().filter(|l|l["operation"]["kind"]=="component").map(|l|&l["operation"]["component_ref"]).collect())}

struct Program<'a>{defs:BTreeMap<&'a str,&'a V>,limits:&'a Limits,cost:u64}
impl<'a> Program<'a>{
    fn resolve(&self,r:&V)->Res<&'a V>{
        ref_value(r)?;let d=*self.defs.get(st(&r["id"])?).ok_or("parser.graph.reference")?;
        check(d["ref"]==*r,"parser.graph.reference")?;Ok(d)
    }
    fn new(p:&'a Parser,definitions:&'a [V])->Res<Self>{
        let(_,limits)=graph_parts(p)?;validate_parser(p)?;
        let mut defmap=BTreeMap::new();for d in definitions{let id=name(&d["ref"]["id"])?;check(defmap.insert(id,d).is_none(),INVALID)?;}
        let mut program=Self{defs:defmap,limits,cost:0};
        let roots=roots(p)?;let mut needed=BTreeSet::new();let mut stack=roots.clone();
        while let Some(r)=stack.pop(){
            let d=program.resolve(r)?;let id=st(&d["ref"]["id"])?;
            if needed.insert(id){definition_shape(d,limits)?;stack.extend(deps(d)?);}
        }
        check(needed.len() as u64<=limits.max_components,INVALID)?;
        program.defs.retain(|id,_|needed.contains(id));
        let mut memo=BTreeMap::new();let mut visiting=BTreeSet::new();
        for r in roots{
            let (cost,_)=program.cost(r,&mut memo,&mut visiting,1)?;
            program.cost=program.cost.checked_add(cost).ok_or(INVALID)?;
        }
        check(program.cost<=limits.max_component_visits,"parser.graph.static_budget")?;Ok(program)
    }
    fn cost(&self,r:&V,memo:&mut BTreeMap<String,(u64,u64)>,visiting:&mut BTreeSet<String>,depth:u64)->Res<(u64,u64)>{
        let d=self.resolve(r)?;let id=st(&d["ref"]["id"])?;
        check(depth<=self.limits.max_depth&&!visiting.contains(id),"parser.graph.cycle")?;
        if let Some(c)=memo.get(id){return Ok(*c)}
        visiting.insert(id.to_owned());let mut visits=1u64;let mut height=1u64;
        if d["kind"]=="composite"{
            let e=&d["expression"];
            let mut children=vec![];
            match st(&e["kind"])?{
                "sequence"=>for a in arr(&e["parts"])?{
                    if a["take"]["kind"]=="literal"{check(self.resolve(&a["component_ref"])?["kind"]=="literal","parser.graph.delimiter")?;}
                    if a["take"]["kind"]=="until"{check(self.resolve(&a["take"]["delimiter_ref"])?["kind"]=="literal","parser.graph.delimiter")?;}
                    children.push((self.cost(&a["component_ref"],memo,visiting,depth+1)?,1));
                },
                "choice"=>for a in arr(&e["alternatives"])?{children.push((self.cost(&a["component_ref"],memo,visiting,depth+1)?,1));},
                "optional"=>children.push((self.cost(&e["component_ref"],memo,visiting,depth+1)?,1)),
                "repeat"=>{
                    check(self.resolve(&e["separator_ref"])?["kind"]=="literal","parser.graph.delimiter")?;
                    let n=e["max"].as_u64().ok_or(INVALID)?;
                    children.push((self.cost(&e["component_ref"],memo,visiting,depth+1)?,n));
                    children.push((self.cost(&e["separator_ref"],memo,visiting,depth+1)?,n.saturating_sub(1)));
                }
                _=>return Err(INVALID),
            }
            for ((c,h),n) in children{
                visits=visits.checked_add(c.checked_mul(n).ok_or(INVALID)?).ok_or(INVALID)?;
                height=height.max(1+h);
            }
        }
        visiting.remove(id);
        check(visits<=self.limits.max_component_visits&&height<=self.limits.max_depth,"parser.graph.static_budget")?;
        let c=(visits,height);memo.insert(id.to_owned(),c);Ok(c)
    }
    fn literals(&self,r:&V)->Res<&'a Vec<V>>{let d=self.resolve(r)?;check(d["kind"]=="literal",INVALID)?;arr(&d["values"])}
    fn prefix<'t>(&self,r:&V,t:&'t str,m:&mut Meter)->Res<&'t str>{
        let mut found=None;let mut matches=0;
        for v in self.literals(r)?{let v=st(v)?;m.charge(v.len(),self.limits)?;if t.starts_with(v){matches+=1;found=Some(&t[..v.len()]);}}
        check(matches<=1,AMBIGUOUS)?;found.ok_or(NOMATCH)
    }
    fn delimiter<'t>(&self,r:&V,t:&'t str,m:&mut Meter)->Res<Option<(usize,&'t str)>>{
        let mut found=None;let mut ambiguous=false;
        for v in self.literals(r)?{
            let v=st(v)?;m.charge(t.len()+v.len(),self.limits)?;
            if let Some(i)=t.find(v){
                if found.is_none_or(|(pos,_)|i<pos){found=Some((i,&t[i..i+v.len()]));ambiguous=false;}
                else if found.is_some_and(|(pos,_)|i==pos){ambiguous=true;}
            }
        }
        if ambiguous{return Err(AMBIGUOUS)}Ok(found)
    }
    fn take<'t>(&self,a:&V,t:&'t str,m:&mut Meter)->Res<&'t str>{
        let mode=&a["take"];
        match st(&mode["kind"])?{
            "rest"=>Ok(t),
            "literal"=>self.prefix(&a["component_ref"],t,m),
            "until"=>self.delimiter(&mode["delimiter_ref"],t,m)?.map(|(i,_)|&t[..i]).ok_or(NOMATCH),
            "bytes"=>{m.charge(t.len(),self.limits)?;t.get(..mode["count"].as_u64().ok_or(INVALID)?as usize).ok_or(NOMATCH)}
            "words"=>{
                m.charge(t.len(),self.limits)?;let count=mode["count"].as_u64().ok_or(INVALID)?;let mut i=0;
                for n in 0..count{
                    if i>=t.len()||t.as_bytes()[i]==b' '{break}
                    let j=t[i..].find(' ').map_or(t.len(),|x|i+x);
                    if n+1==count{return Ok(&t[..j])}
                    i=j;while i<t.len()&&t.as_bytes()[i]==b' '{i+=1;}
                }Err(NOMATCH)
            }
            _=>Err(INVALID),
        }
    }
    fn matched(&self,r:&V,t:&str,m:&mut Meter,offset:usize,layer:&str)->Res<Maybe>{
        let d=self.resolve(r)?;let p=self.limits;m.visit(p)?;m.charge(t.len(),p)?;
        let result=(||->Res<Maybe>{
            let v=match st(&d["kind"])?{
                "literal"=>{let mut hit=false;for v in arr(&d["values"])?{let s=st(v)?;m.charge(s.len(),p)?;hit|=s==t;}check(hit,NOMATCH)?;Some(json!(t))}
                "atom"=>{check(atom_match(&d["matcher"],t,m,p)?,NOMATCH)?;Some(json!(t))}
                _=>{
                    let e=&d["expression"];match st(&e["kind"])?{
                        "sequence"=>{
                            let mut cursor=0;let mut values=Map::new();
                            for a in arr(&e["parts"])?{
                                let sub=self.take(a,&t[cursor..],m)?;
                                if let Some(v)=self.matched(&a["component_ref"],sub,m,offset+cursor,layer)?{values.insert(st(&a["id"])?.to_owned(),v);}
                                cursor+=sub.len();
                            }
                            check(cursor==t.len(),NOMATCH)?;Some(V::Object(values))
                        }
                        "choice"=>{
                            let mut hit=None;let mut n=0;
                            for a in arr(&e["alternatives"])?{
                                match self.matched(&a["component_ref"],t,m,offset,layer){
                                    Ok(v)=>{n+=1;hit=Some((st(&a["id"])?.to_owned(),v));}
                                    Err(NOMATCH)=>{},Err(e)=>return Err(e),
                                }
                            }
                            check(n>0,NOMATCH)?;check(n==1,AMBIGUOUS)?;
                            let (key,v)=hit.unwrap();let mut result=Map::new();if let Some(v)=v{result.insert(key,v);}Some(V::Object(result))
                        }
                        "optional"=>if t.is_empty(){None}else{self.matched(&e["component_ref"],t,m,offset,layer)?},
                        "repeat"=>{
                            let mut values=vec![];let mut cursor=0;
                            if !t.is_empty(){loop{
                                check((values.len()as u64)<e["max"].as_u64().ok_or(INVALID)?,NOMATCH)?;
                                let found=self.delimiter(&e["separator_ref"],&t[cursor..],m)?;
                                let end=found.map_or(t.len(),|(i,_)|cursor+i);
                                values.push(self.matched(&e["component_ref"],&t[cursor..end],m,offset+cursor,layer)?.ok_or(NOMATCH)?);
                                if let Some((_,sep))=found{self.matched(&e["separator_ref"],sep,m,offset+end,layer)?;cursor=end+sep.len();check(cursor<t.len(),NOMATCH)?;}
                                else{break}
                            }}
                            check(values.len()as u64>=e["min"].as_u64().ok_or(INVALID)?,NOMATCH)?;Some(json!(values))
                        }
                        _=>return Err(INVALID),
                    }
                }
            };
            if let Some(ref value)=v{m.value(value,p)?;}Ok(v)
        })();
        let status=match &result{Ok(_)=>"matched",Err(e)if *e==AMBIGUOUS=>"ambiguous",_=>"no_match"};
        m.row(json!({"kind":"component","layer":layer,"component_ref":r,"byte_start":offset,"byte_length":t.len(),"status":status}),p)?;
        result
    }
}

fn in_ranges(v:&V,c:char)->Res<bool>{
    for r in arr(v)?{let a=arr(r)?;if(a[0].as_u64().ok_or(INVALID)?..=a[1].as_u64().ok_or(INVALID)?).contains(&(c as u64)){return Ok(true)}}
    Ok(false)
}
fn regular(n:&V,text:&str,m:&mut Meter,p:&Limits)->Res<bool>{
    let chars:Vec<char>=text.chars().collect();let mut memo=BTreeMap::new();
    fn ends(n:&V,start:usize,chars:&[char],m:&mut Meter,p:&Limits,memo:&mut BTreeMap<(Vec<u8>,usize),BTreeSet<usize>>)->Res<BTreeSet<usize>>{
        let key=(serde_json_canonicalizer::to_vec(n).map_err(|_|INVALID)?,start);
        m.charge(key.0.len(),p)?;
        if let Some(x)=memo.get(&key){return Ok(x.clone())}
        m.item(p)?;m.charge(1,p)?;let mut out=BTreeSet::new();
        match st(&n["op"])?{
            "literal"=>{let v=st(&n["value"])?;m.charge(v.len(),p)?;let s:Vec<_>=v.chars().collect();
                if chars.get(start..start+s.len()).is_some_and(|x|x==s.as_slice()){out.insert(start+s.len());}}
            "class"=>{m.charge(arr(&n["ranges"])?.len(),p)?;if let Some(c)=chars.get(start){if in_ranges(&n["ranges"],*c)?{out.insert(start+1);}}}
            "alt"=>for child in arr(&n["items"])?{out.extend(ends(child,start,chars,m,p,memo)?);m.charge(out.len(),p)?;},
            "seq"=>{out.insert(start);for child in arr(&n["items"])?{let mut next=BTreeSet::new();for i in out{next.extend(ends(child,i,chars,m,p,memo)?);m.charge(1+next.len(),p)?;}out=next;}}
            "repeat"=>{
                let min=n["min"].as_u64().ok_or(INVALID)?;let max=n["max"].as_u64().ok_or(INVALID)?;
                let mut current=BTreeSet::from([start]);
                for i in 0..=max{m.charge(1,p)?;if i>=min{out.extend(&current);}if i==max||current.is_empty(){break}
                    let mut next=BTreeSet::new();for pos in current{next.extend(ends(&n["node"],pos,chars,m,p,memo)?);m.charge(1+next.len(),p)?;}current=next;}
            }
            _=>return Err(INVALID),
        }
        memo.insert(key,out.clone());Ok(out)
    }
    Ok(ends(n,0,&chars,m,p,&mut memo)?.contains(&chars.len()))
}
fn python_space(c:char)->bool{c.is_whitespace()||matches!(c,'\u{001c}'..='\u{001f}')}
fn atom_match(a:&V,t:&str,m:&mut Meter,p:&Limits)->Res<bool>{
    m.charge(t.len(),p)?;Ok(match st(&a["kind"])?{
        "text"=>!t.is_empty(),
        "token"=>!t.is_empty()&&t.chars().all(|c|!python_space(c)&&(c as u32)>=32&&c as u32!=127),
        "uint"=>!t.is_empty()&&t.bytes().all(|b|b.is_ascii_digit()),
        "hex"=>t.starts_with("0x")&&t.len()>2&&t[2..].bytes().all(|b|b.is_ascii_hexdigit()),
        "ipv4"=>t.parse::<Ipv4Addr>().is_ok(),
        "ipv6"=>t.parse::<Ipv6Addr>().is_ok()&&!t.contains('%'),
        "words"=>!t.is_empty()&&!t.starts_with(' ')&&!t.ends_with(' ')&&t.chars().all(|c|c==' '||!python_space(c))&&
            t.split(' ').filter(|x|!x.is_empty()).count()as u64==a["count"].as_u64().ok_or(INVALID)?,
        "ascii-class"=>{
            let count=t.chars().count()as u64;let mut hit=a["min"].as_u64().ok_or(INVALID)?<=count&&count<=a["max"].as_u64().ok_or(INVALID)?;
            for c in t.chars(){m.charge(arr(&a["ranges"])?.len(),p)?;hit&=in_ranges(&a["ranges"],c)?;}hit
        }
        "regular"=>regular(&a["expression"],t,m,p)?,
        _=>return Err(INVALID),
    })
}
fn csv(text:&str,delimiter:char,quote:char)->Res<Vec<String>>{
    check(!text.contains('\r')&&!text.contains('\n'),CODEC)?;let chars:Vec<char>=text.chars().collect();let mut fields=vec![];let mut i=0;
    loop{
        let mut field=String::new();
        if chars.get(i)==Some(&quote){i+=1;loop{let c=*chars.get(i).ok_or(CODEC)?;i+=1;if c==quote{
            if chars.get(i)==Some(&quote){field.push(c);i+=1;}else{break}
        }else{field.push(c)}}check(i==chars.len()||chars[i]==delimiter,CODEC)?;}
        else{while i<chars.len()&&chars[i]!=delimiter{check(chars[i]!=quote,CODEC)?;field.push(chars[i]);i+=1;}}
        fields.push(field);if i==chars.len(){return Ok(fields)}i+=1;
    }
}
fn kv(text:&str,separator:char,assignment:char,quote:Option<char>)->Res<V>{
    let chars:Vec<_>=text.chars().collect();let mut o=Map::new();let mut i=0;
    while i<chars.len(){
        let start=i;while i<chars.len()&&chars[i]!=separator&&chars[i]!=assignment{
            check(!python_space(chars[i])&&chars[i]!='\\'&&Some(chars[i])!=quote,CODEC)?;i+=1;
        }
        check(i>start&&i<chars.len()&&chars[i]==assignment,CODEC)?;let key:String=chars[start..i].iter().collect();i+=1;
        check(!o.contains_key(&key),CODEC)?;let mut value=String::new();
        if quote.is_some()&&chars.get(i).copied()==quote{
            i+=1;loop{let mut c=*chars.get(i).ok_or(CODEC)?;i+=1;
                if Some(c)==quote{break}if c=='\\'{c=*chars.get(i).ok_or(CODEC)?;i+=1;check(Some(c)==quote||c=='\\',CODEC)?;}value.push(c);}
            check(i==chars.len()||chars[i]==separator,CODEC)?;
        }else{while i<chars.len()&&chars[i]!=separator{let c=chars[i];check(c!=assignment&&Some(c)!=quote&&c!='\\'&&c!='\r'&&c!='\n',CODEC)?;value.push(c);i+=1;}}
        o.insert(key,json!(value));if i==chars.len(){break}i+=1;check(i<chars.len(),CODEC)?;
    }Ok(V::Object(o))
}
fn cef(text:&str)->Res<V>{
    check(text.starts_with("CEF:")&&!text.contains('\r')&&!text.contains('\n'),CODEC)?;
    let chars:Vec<_>=text.chars().collect();let mut i=4;let mut header=Map::new();
    for name in ["version","vendor","product","device_version","signature","name","severity"]{
        let mut s=String::new();loop{let mut c=*chars.get(i).ok_or(CODEC)?;i+=1;if c=='|'{break}
            if c=='\\'{c=*chars.get(i).ok_or(CODEC)?;i+=1;check(c=='\\'||c=='|',CODEC)?;}s.push(c);}
        check(!s.is_empty()&&(name!="version"||s.bytes().all(|b|b.is_ascii_digit())),CODEC)?;header.insert(name.to_owned(),json!(s));
    }
    let key_char=|c:char|c.is_ascii_alphanumeric()||"_.-".contains(c);let mut ext=Map::new();
    while i<chars.len(){
        let start=i;while i<chars.len()&&key_char(chars[i]){i+=1;}
        check(i>start&&i<chars.len()&&chars[i]=='=',CODEC)?;let key:String=chars[start..i].iter().collect();i+=1;check(!ext.contains_key(&key),CODEC)?;
        let mut s=String::new();
        while i<chars.len(){let c=chars[i];
            if c=='\\'{i+=1;let c=*chars.get(i).ok_or(CODEC)?;check(matches!(c,'\\'|'='|'n'|'r'|'|'),CODEC)?;s.push(match c{'n'=>'\n','r'=>'\r',x=>x});i+=1;continue}
            check(c!='=',CODEC)?;
            if c==' '{let mut j=i+1;while j<chars.len()&&key_char(chars[j]){j+=1;}if j>i+1&&chars.get(j)==Some(&'='){i+=1;break}}
            s.push(c);i+=1;
        }ext.insert(key,json!(s));
    }Ok(json!({"header":header,"extensions":ext}))
}
fn decode_layer(op:&V,t:&str)->Res<V>{
    match st(&op["kind"])?{
        "json"=>{let v=strict(t.as_bytes()).map_err(|_|CODEC)?;check(if op["root"]=="object"{v.is_object()}else{v.is_array()},CODEC)?;Ok(v)}
        "csv"=>{let f=csv(t,char_ascii(&op["delimiter"])?,char_ascii(&op["quote"])?)?;let c=arr(&op["columns"])?;
            check(f.len()==c.len(),CODEC)?;let mut o=Map::new();for(k,v)in c.iter().zip(f){o.insert(st(k)?.to_owned(),json!(v));}Ok(V::Object(o))}
        "kv"=>kv(t,char_ascii(&op["separator"])?,char_ascii(&op["assignment"])?,if op["quote"].is_null(){None}else{Some(char_ascii(&op["quote"])?) }),
        "cef"=>cef(t),
        _=>Err(INVALID),
    }
}
pub(super) fn capture_path(p:&Parser,key:&str)->Res<String>{
    let(g,_)=graph_parts(p)?;let x=arr(&g["exports"])?.iter().find(|x|x["key"]==key).ok_or(INVALID)?;
    Ok(format!("graph:{}{}",st(&x["layer"])?,st(&x["pointer"])?))
}
// Borrow the already validated, immutable parser and exact component closure.
// This object is scoped to one loaded snapshot (never cached across bundles).
pub(super) struct PreparedGraph<'a>{parser:&'a Parser,program:Program<'a>}
impl<'a> PreparedGraph<'a>{
    pub(super) fn new(p:&'a Parser,definitions:&'a[V])->Res<Self>{
        Ok(Self{parser:p,program:Program::new(p,definitions)?})
    }
    pub(super) fn run(&self,raw:&str)->Res<V>{run_prepared(self.parser,&self.program,raw)}
    pub(super) fn run_for(&self,p:&Parser,raw:&str)->Res<V>{
        check(std::ptr::eq(p,self.parser),"parser.graph.reference")?;self.run(raw)
    }
}
// Cold reference used by the gate and differential tests.
pub(super) fn run(p:&Parser,definitions:&[V],raw:&str)->Res<V>{
    PreparedGraph::new(p,definitions)?.run(raw)
}
fn run_prepared(p:&Parser,program:&Program<'_>,raw:&str)->Res<V>{
    let(g,limits)=graph_parts(p)?;let mut m=Meter::default();
    let result=(||->Res<Obj>{
        check(raw.len()<=p.max_bytes&&raw.len()as u64<=limits.max_input_bytes,"parser.resource")?;
        let mut values:BTreeMap<String,V>=BTreeMap::new();
        for l in arr(&g["layers"])?{
            m.layer(limits)?;let s=&l["source"];let id=st(&l["id"])?;
            let t=if s["kind"]=="raw"{raw}else{pick(values.get(st(&s["layer"])?).ok_or("parser.graph.layer_input")?,st(&s["pointer"])?).and_then(V::as_str).ok_or("parser.graph.layer_input")?};
            m.charge(t.len(),limits)?;let op=&l["operation"];
            let v=if op["kind"]=="component"{program.matched(&op["component_ref"],t,&mut m,0,id)?.ok_or("parser.graph.layer_input")?}else{decode_layer(op,t)?};
            m.value(&v,limits)?;m.row(json!({"kind":"layer","layer":id,"codec":op["kind"],"status":"matched","byte_length":t.len()}),limits)?;
            values.insert(id.to_owned(),v);
        }
        for s in arr(&g["selectors"])?{
            m.charge(1,limits)?;
            let v=pick(values.get(st(&s["layer"])?).ok_or(INVALID)?,st(&s["pointer"])?);
            check(v==Some(&s["value"]),"parser.graph.selector_no_match")?;
        }
        let mut caps=Obj::new();
        for c in &p.captures{
            let x=arr(&g["exports"])?.iter().find(|x|x["key"]==c.key).ok_or(INVALID)?;
            let v=pick(values.get(st(&x["layer"])?).ok_or(INVALID)?,st(&x["pointer"])?);m.charge(1,limits)?;
            let path=capture_path(p,&c.key)?;
            let row=if let Some(v)=v{check(scalar(v),"parser.graph.export_type")?;json!({"state":"present","path":path,"value":v})}
                else{check(!c.required,"parser.graph.export_missing")?;json!({"state":"missing","path":path})};
            caps.insert(c.name.clone(),row);
        }
        m.value(&json!(caps),limits)?;Ok(caps)
    })();
    let usage=m.usage();
    match result{
        Ok(caps)=>Ok(json!({"outcome":"unique_match","matched_parsers":[p.r],"parser":p.r,"capture_schema":p.capture_schema,"diagnostics":[],"captures":caps,"trace":m.trace,"resource_usage":usage})),
        Err(e)=>{
            let no=matches!(e,NOMATCH|CODEC|"parser.graph.layer_input"|"parser.graph.selector_no_match"|"parser.graph.export_missing"|"parser.graph.export_type");
            let reason=if e==INVALID{"parser.graph.input"}else{e};
            Ok(json!({"outcome":if no{"unknown_format"}else{"parser_error"},"matched_parsers":[],"diagnostics":[reason],"captures":V::Null,"trace":m.trace,"resource_usage":usage}))
        }
    }
}
pub(super) fn dispatch_plan(ps:&[Parser],definitions:&[V])->Res<V>{
    let mut previous=None;for d in definitions{
        let id=name(&d["ref"]["id"])?;check(previous.is_none_or(|x|x<id),INVALID)?;previous=Some(id);
    }
    let mut seen=BTreeSet::new();let mut out:BTreeMap<String,[u64;5]>=BTreeMap::new();
    for p in ps{if p.codec!=Codec::ComponentGraph{continue}
        let program=Program::new(p,definitions)?;
        for id in program.defs.keys(){seen.insert(*id);}
        let row=out.entry(p.source.clone()).or_insert([0;5]);
        for(i,n)in [1,program.cost,program.limits.max_component_visits,program.limits.max_work,program.limits.max_trace_bytes].into_iter().enumerate(){
            row[i]=row[i].checked_add(n).ok_or(INVALID)?;check(row[i]<=MAX_INT,INVALID)?;
        }
    }
    check(seen.len()==definitions.len(),"parser.graph.closure")?;
    let map:Map<String,V>=out.into_iter().map(|(k,r)|(k,json!({"graph_candidates":r[0],"worst_component_visits":r[1],"max_component_visits":r[2],"max_work":r[3],"max_trace_bytes":r[4]}))).collect();Ok(V::Object(map))
}
