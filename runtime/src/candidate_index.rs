//! A73 native candidate-selection experiment. Compiled only by cargo test.
//! The deployed evaluator remains exhaustive. No IR limits are relaxed.
use super::*;
use std::{borrow::Cow, collections::VecDeque, hint::black_box, time::Instant};

#[derive(Clone,Copy,Debug,Serialize)]
struct IndexLimits {
    max_rules:usize,
    max_states:usize,
    max_pattern_bytes:usize,
    max_scan_bytes:usize,
    max_json_pins:usize,
}
impl IndexLimits {
    fn validate(self)->Res<()> {
        check([self.max_rules,self.max_states,self.max_pattern_bytes,self.max_scan_bytes,self.max_json_pins]
            .iter().all(|n|*n>0),"candidate.index.limit")
    }
}
#[derive(Clone,Copy,Debug)]
enum Strategy { Trie,Aho,Hybrid }
impl Strategy {
    fn name(self)->&'static str{match self{Self::Trie=>"trie",Self::Aho=>"aho",Self::Hybrid=>"hybrid"}}
    fn prefix(self)->bool{matches!(self,Self::Trie|Self::Hybrid)}
    fn aho(self)->bool{matches!(self,Self::Aho|Self::Hybrid)}
}
const STRATEGIES:[Strategy;3]=[Strategy::Trie,Strategy::Aho,Strategy::Hybrid];

struct Marks { words:Vec<u64> }
impl Marks {
    fn new(n:usize)->Self{Self{words:vec![0;n.div_ceil(64)]}}
    fn insert(&mut self,i:usize)->bool{
        let mask=1u64<<(i%64);let word=&mut self.words[i/64];
        let new=*word&mask==0;*word|=mask;new
    }
    fn positions(&self,positions:&[usize])->Vec<usize>{
        let mut out=Vec::new();
        for (i,word) in self.words.iter().enumerate(){
            let mut w=*word;
            while w!=0{let bit=w.trailing_zeros()as usize;out.push(positions[i*64+bit]);w&=w-1;}
        }
        out
    }
}
#[derive(Default,Debug)]
struct Node {
    edges:BTreeMap<u8,usize>,
    outputs:Vec<usize>, // local source positions; stored only once
    fail:usize,
    output_link:Option<usize>,
}
#[derive(Debug)]
struct Automaton { nodes:Vec<Node>,aho:bool }
#[derive(Debug)]
struct Capacity;
type Cap<T>=Result<T,Capacity>;

impl Automaton {
    fn build(patterns:&[(Vec<u8>,usize)],max_states:usize,aho:bool)->Cap<Self>{
        if max_states==0{return Err(Capacity)}
        let mut nodes=vec![Node::default()];
        for (pattern,position) in patterns{
            let mut state=0;
            for &byte in pattern{
                state=if let Some(&next)=nodes[state].edges.get(&byte){next}else{
                    if nodes.len()>=max_states{return Err(Capacity)}
                    let next=nodes.len();nodes.push(Node::default());nodes[state].edges.insert(byte,next);next
                };
            }
            nodes[state].outputs.push(*position);
        }
        if aho{
            let mut pending:VecDeque<_>=nodes[0].edges.values().copied().collect();
            while let Some(state)=pending.pop_front(){
                let next:Vec<_>=nodes[state].edges.iter().map(|(k,v)|(*k,*v)).collect();
                for (byte,child) in next{
                    pending.push_back(child);
                    let mut fallback=nodes[state].fail;
                    while fallback!=0&&!nodes[fallback].edges.contains_key(&byte){fallback=nodes[fallback].fail;}
                    let target=nodes[fallback].edges.get(&byte).copied().unwrap_or(0);
                    nodes[child].fail=target;
                    nodes[child].output_link=if nodes[target].outputs.is_empty(){nodes[target].output_link}else{Some(target)};
                }
            }
        }
        Ok(Self{nodes,aho})
    }
    fn mark(&self,raw:&[u8],marks:&mut Marks){
        let mut state=0;
        if !self.aho{
            for byte in raw{
                let Some(&next)=self.nodes[state].edges.get(byte)else{break};state=next;
                for &i in &self.nodes[state].outputs{marks.insert(i);}
            }
            return;
        }
        // Each terminal output list is visited at most once per observation;
        // failure-link duplicates cannot amplify output work by input length.
        let mut visited=Marks::new(self.nodes.len());
        for byte in raw{
            while state!=0&&!self.nodes[state].edges.contains_key(byte){state=self.nodes[state].fail;}
            state=self.nodes[state].edges.get(byte).copied().unwrap_or(0);
            let mut output=if self.nodes[state].outputs.is_empty(){self.nodes[state].output_link}else{Some(state)};
            while let Some(i)=output{
                if !visited.insert(i){break}
                for &position in &self.nodes[i].outputs{marks.insert(position);}
                output=self.nodes[i].output_link;
            }
        }
    }
}

#[derive(Default,Debug,Serialize)]
struct IndexStats {
    sources:usize,
    disabled_sources:usize,
    states:usize,
    pattern_bytes:usize,
    json_pins:usize,
}
type Pins=BTreeMap<String,BTreeMap<String,Vec<usize>>>;
#[derive(Debug)]
struct Group {
    positions:Vec<usize>,
    all_json:bool,
    /// Sorted by byte ceiling, local position. Only actual per-rule errors
    /// enter the candidates, without scanning every parser on each input.
    resource:Vec<(usize,usize)>,
    fallback:Vec<usize>,
    prefix:Option<Automaton>,
    substring:Option<Automaton>,
    json_pins:Pins,
    stats:IndexStats,
    disabled:bool,
}
struct Selection<'a>{positions:Cow<'a,[usize]>,used_index:bool}

impl Group {
    fn build(rows:&[(usize,&Parser)],limits:IndexLimits,strategy:Strategy)->Self{
        let positions=rows.iter().map(|(i,_)|*i).collect();
        let all_json=rows.iter().all(|(_,p)|p.codec==Codec::JsonObject);
        let mut resource:Vec<_>=rows.iter().enumerate().map(|(local,(_,p))|(p.max_bytes,local)).collect();
        resource.sort_unstable();
        let mut group=Self{positions,all_json,resource,fallback:vec![],prefix:None,substring:None,json_pins:Pins::new(),stats:IndexStats::default(),disabled:false};
        let create=(||->Cap<()>{
            let mut prefix=vec![];let mut substring=vec![];
            for (local,(_,parser)) in rows.iter().enumerate(){
                let p=*parser;
                if p.codec==Codec::JsonObject{
                    let (key,value)=p.discriminators.first_key_value().ok_or(Capacity)?;
                    group.stats.json_pins=group.stats.json_pins.checked_add(1).ok_or(Capacity)?;
                    if group.stats.json_pins>limits.max_json_pins{return Err(Capacity)}
                    group.json_pins.entry(key.clone()).or_default().entry(value.clone()).or_default().push(local);
                    continue;
                }
                let fact=match p.codec{
                    Codec::LiteralTemplate=>{
                        let t=p.template.as_ref().ok_or(Capacity)?;
                        let first=&t.parts.first().ok_or(Capacity)?.literal;
                        if strategy.prefix()&&!first.is_empty(){Some((true,first.clone()))}
                        else if strategy.aho(){
                            t.parts.iter().map(|a|&a.literal).chain(std::iter::once(&t.suffix))
                                .max_by_key(|x|(x.len(),x.as_str())).filter(|x|!x.is_empty()).map(|x|(false,x.clone()))
                        }else{None}
                    }
                    Codec::OrderedKv if strategy.aho()=>{
                        p.captures.iter().skip(1).filter(|c|c.required)
                            .max_by_key(|c|(c.key.len(),c.key.as_str())).map(|c|(false,format!(" {}=",c.key)))
                    }
                    // Do not use graph success-only facts. The graph may
                    // produce errors before reaching a mandatory selector.
                    _=>None,
                };
                if let Some((anchored,pattern))=fact{
                    group.stats.pattern_bytes=group.stats.pattern_bytes.checked_add(pattern.len()).ok_or(Capacity)?;
                    if group.stats.pattern_bytes>limits.max_pattern_bytes{return Err(Capacity)}
                    (if anchored{&mut prefix}else{&mut substring}).push((pattern.into_bytes(),local));
                }else{group.fallback.push(local);}
            }
            if !prefix.is_empty(){
                let a=Automaton::build(&prefix,limits.max_states,false)?;
                group.stats.states=a.nodes.len();group.prefix=Some(a);
            }
            if !substring.is_empty(){
                let a=Automaton::build(&substring,limits.max_states.saturating_sub(group.stats.states),true)?;
                group.stats.states+=a.nodes.len();group.substring=Some(a);
            }
            Ok(())
        })();
        if create.is_err(){
            // Atomic source degradation: no incomplete filter may suppress
            // a possible hit or diagnostic.
            group.disabled=true;group.prefix=None;group.substring=None;group.json_pins.clear();
            group.fallback.clear();group.stats=IndexStats::default();
        }
        group
    }
    fn select(&self,raw:&[u8],json:Option<&Obj>,limits:IndexLimits)->Selection<'_>{
        if self.disabled||raw.len()>limits.max_scan_bytes{
            return Selection{positions:Cow::Borrowed(&self.positions),used_index:false};
        }
        let mut marks=Marks::new(self.positions.len());
        for &i in &self.fallback{marks.insert(i);}
        if let Some(a)=&self.prefix{a.mark(raw,&mut marks);}
        if let Some(a)=&self.substring{a.mark(raw,&mut marks);}
        if let Some(json)=json{
            for (key,v) in json{
                if let(Some(values),Some(value))=(self.json_pins.get(key),v.as_str()){
                    if let Some(positions)=values.get(value){for &i in positions{marks.insert(i);}}
                }
            }
        }
        // A legacy parser's size error is not a no-match. Retain even if a
        // necessary success literal is absent.
        let stop=self.resource.partition_point(|(max,_)|*max<raw.len());
        for &(_,i) in &self.resource[..stop]{marks.insert(i);}
        Selection{positions:Cow::Owned(marks.positions(&self.positions)),used_index:true}
    }
}

/// Borrows exact parser snapshot and component closure without permitting
/// mutation or cross-bundle reuse. Larger arrays are standalone test-only,
/// independently shape-validated and explicitly bounded, not admitted IR.
struct Index<'a>{
    parsers:&'a [Parser],components:&'a [V],
    groups:BTreeMap<&'a str,Group>,limits:IndexLimits,stats:IndexStats,
}
struct Observed{result:V,evaluated:usize,used_index:bool}
impl<'a> Index<'a>{
    fn build(parsers:&'a [Parser],components:&'a [V],limits:IndexLimits,strategy:Strategy)->Res<Self>{
        limits.validate()?;
        check(!parsers.is_empty()&&parsers.len()<=limits.max_rules&&unique(parsers.iter().map(|p|p.r.id.as_str())),"candidate.index.rule_bound")?;
        for p in parsers{check(p.r.valid(),"candidate.index.rule_ref")?;validate_parser(p)?;}
        if parsers.iter().any(|p|p.codec==Codec::ComponentGraph){parser_graph::dispatch_plan(parsers,components)?;}
        else{check(components.is_empty(),"candidate.index.component_scope")?;}
        let mut rows:BTreeMap<&str,Vec<_>>=BTreeMap::new();
        for (i,p)in parsers.iter().enumerate(){rows.entry(&p.source).or_default().push((i,p));}
        let mut stats=IndexStats::default();let mut groups=BTreeMap::new();let mut remaining=limits;
        for (source,rows)in rows{
            let g=Group::build(&rows,remaining,strategy);stats.sources+=1;
            if g.disabled{stats.disabled_sources+=1;}
            else{
                stats.states+=g.stats.states;stats.pattern_bytes+=g.stats.pattern_bytes;stats.json_pins+=g.stats.json_pins;
                remaining.max_states-=g.stats.states;remaining.max_pattern_bytes-=g.stats.pattern_bytes;remaining.max_json_pins-=g.stats.json_pins;
            }
            groups.insert(source,g);
        }
        Ok(Self{parsers,components,groups,limits,stats})
    }
    fn selection(&self,raw:&[u8],source:&str,jr:Option<&Obj>,indexed:bool)->Selection<'_>{
        if raw.len()>MAX_INPUT{return Selection{positions:Cow::Borrowed(&[]),used_index:false}}
        let Some(g)=self.groups.get(source)else{return Selection{positions:Cow::Borrowed(&[]),used_index:false}};
        if indexed{g.select(raw,jr,self.limits)}else{Selection{positions:Cow::Borrowed(&g.positions),used_index:false}}
    }
    fn observe(&self,x:&Input,indexed:bool)->Res<Observed>{
        x.validate()?;
        let Some(g)=self.groups.get(x.source.as_str())else{return Ok(Observed{result:parser_preview_result(Err(failure("unknown_format",&[],"parser.source"))),evaluated:0,used_index:false})};
        if x.raw.len()>MAX_INPUT{return Ok(Observed{result:parser_preview_result(Err(failure("parser_error",&[],"parser.resource"))),evaluated:0,used_index:false})}
        let jr=decoded_record(x);
        let selected=self.selection(x.raw.as_bytes(),&x.source,jr.as_ref(),indexed);
        let result=parser_preview_result(parse_candidates(selected.positions.iter().map(|&i|&self.parsers[i]),self.components,x,jr.as_ref(),g.all_json)?);
        Ok(Observed{result,evaluated:selected.positions.len(),used_index:selected.used_index})
    }
}

fn limits(n:usize)->IndexLimits{
    // Bench/test policy, not a production cap. Current deployed F05 max=32;
    // larger independent shape-valid arrays exist only inside this test module.
    IndexLimits{max_rules:n,max_states:131072,max_pattern_bytes:262144,max_scan_bytes:4096,max_json_pins:n.max(1)}
}
fn cap(k:&str,required:bool)->V{json!({"name":k,"key":k,"required":required})}
fn lower(mut v:V)->Parser{
    let d=digest(&v);let row=v.as_object_mut().unwrap();
    let id=row.remove("id").unwrap();let version=row.remove("version").unwrap();row.remove("format").unwrap();
    row.insert("ref".to_owned(),json!({"id":id,"version":version,"digest":d}));let p:Parser=decode(v).unwrap();
    assert!(p.r.valid());validate_parser(&p).unwrap();p
}
fn native_source(id:&str,codec:&str,source:&str,captures:Vec<V>)->V{
    json!({"format":"ares.parser/1.0.0","id":id,"version":"1.0.0","source":source,"capture_schema":"1.0.0",
          "codec":codec,"max_bytes":4096,"discriminators":{},"captures":captures})
}
fn template(id:&str,source:&str,prefix:&str,suffix:&str,max_bytes:usize)->Parser{
    let mut v=native_source(id,"literal-template",source,vec![cap("value",true)]);
    v["max_bytes"]=json!(max_bytes);v["template"]=json!({"parts":[{"literal":prefix,"key":"value","mode":"token","words":1}],"suffix":suffix});lower(v)
}
fn ordered_rule(id:&str,source:&str,key:&str,required:bool)->Parser{
    lower(native_source(id,"ordered-kv",source,vec![cap("head",true),cap(key,required)]))
}
fn json_rule(id:&str,source:&str,value:&str)->Parser{
    let mut v=native_source(id,"json-object",source,vec![cap("value",true)]);v["discriminators"]=json!({"kind":value});lower(v)
}
fn input(raw:impl Into<String>,source:&str)->Input{
    Input{raw:raw.into(),source:source.to_owned(),scope:json!({"installation_id":"00000000-0000-4000-8000-00000000000b",
        "tenant_id":"00000000-0000-4000-8000-00000000000c","environment_id":"00000000-0000-4000-8000-00000000000d"}),
        observation_id:"00000000-0000-4000-8000-000000000001".to_owned()}
}
fn from_examples(ex:&V)->Vec<Input>{
    ex.as_array().unwrap().iter().map(|x|decode(json!({"raw":x["raw"],"source":x["source"],"scope":x["scope"],"observation_id":x["observation_id"]})).unwrap()).collect()
}
fn assert_parity(ps:&[Parser],components:&[V],inputs:&[Input]){
    for mode in STRATEGIES{
        let index=Index::build(ps,components,limits(ps.len()),mode).unwrap();
        for x in inputs{
            let expected=parser_preview_result(parse_input(ps,components,x).unwrap());
            let full=index.observe(x,false).unwrap();let selected=index.observe(x,true).unwrap();
            assert_eq!(full.result,expected,"full {}",mode.name());
            assert_eq!(selected.result,expected,"indexed {}",mode.name());
            assert!(selected.evaluated<=full.evaluated);
        }
    }
}

const SOURCE:&str="synthetic.index";
fn varied(n:usize,source:&str)->(Vec<Parser>,Vec<String>){
    let mut ps=Vec::with_capacity(n);let mut raws=Vec::with_capacity(n);
    for i in 0..n{
        let id=format!("index.{i}");match i%4{
            0=>{ps.push(template(&id,source,&format!("PREFIX{i:04}|"),";",4096));raws.push(format!("PREFIX{i:04}|value;"));}
            1=>{ps.push(template(&id,source,"",&format!("|TAIL{i:04}"),4096));raws.push(format!("value|TAIL{i:04}"));}
            2=>{let key=format!("key{i:04}");ps.push(ordered_rule(&id,source,&key,true));raws.push(format!("head {key}=value"));}
            _=>{let value=format!("j{i:04}");ps.push(json_rule(&id,source,&value));raws.push(json!({"kind":value,"value":"☀"}).to_string());}
        }
    }
    (ps,raws)
}
fn population(n:usize,dense:bool)->(Vec<Parser>,Vec<Input>){
    if dense{
        let ps=(0..n).map(|i|template(&format!("dense.{i}"),SOURCE,"DENSE|",";",4096)).collect();
        let rows=(0..256).map(|i|input(if i%8==0{format!("unknown-{i}")}else{format!("DENSE|value{i};")},SOURCE)).collect();
        return (ps,rows);
    }
    let (ps,valid)=varied(n,SOURCE);let mut rows=Vec::new();
    for i in 0..256{
        let raw=match i%16{
            0=>format!("unknown-{i}"),
            1=>"x".repeat(MAX_INPUT+1),
            2=>"{not json}".to_owned(),
            3=>format!("{} trailing",valid[(i*7919+13)%n]),
            4=>r#"{"kind":"\u006a0003","value":"escaped"}"#.to_owned(),
            _=>valid[(i*7919+13)%n].clone(),
        };rows.push(input(raw,SOURCE));
    }
    (ps,rows)
}

#[test]
fn exact_frozen_controls_all_modes(){
    for (b,e) in [
        (include_str!("../../schemas/f07/fixtures/baseline-bundle.json"),include_str!("../../schemas/f05/fixtures/baseline-examples.json")),
        (include_str!("../../schemas/f07/fixtures/template-bundle.json"),include_str!("../../schemas/f05/fixtures/template-examples.json")),
        (include_str!("../../schemas/f07/fixtures/json-bundle.json"),include_str!("../../schemas/f05/fixtures/json-examples.json")),
        (include_str!("../../schemas/f07/fixtures/multimodule-bundle.json"),include_str!("../../schemas/f05/fixtures/multimodule-examples.json")),
        (include_str!("../../schemas/f07/fixtures/graph-bundle.json"),include_str!("../../schemas/f05/fixtures/graph-examples.json")),
    ]{
        let b=Bundle::load(strict(b.as_bytes()).unwrap()).unwrap();
        let examples=strict(e.as_bytes()).unwrap();let xs=from_examples(&examples);
        assert_parity(&b.a.parsers,b.a.parser_components.as_deref().unwrap_or(&[]),&xs);
    }
}
#[test]
fn exact_differential_varied_and_overlap_both_orders(){
    let (mut ps,mut inputs)=population(32,false);
    inputs.extend([input("",SOURCE),input("head\tkey0002=value",SOURCE),input("☀|TAIL0001",SOURCE),
        input(r#"{"kind":"j0003","kind":"j0003","value":"x"}"#,SOURCE),input("PREFIX0000|value;", "other.source")]);
    // Mutate a representative fixed set; inserts and removals are intentional
    // test input data, never old source rules or actual logs.
    let (_,valid)=varied(32,SOURCE);
    for (i,raw) in valid.iter().enumerate(){
        inputs.push(input(format!("{};",raw),SOURCE));inputs.push(input(format!("X{}",raw),SOURCE));
        inputs.push(input(raw.chars().take(raw.chars().count()/2).collect::<String>(),SOURCE));
        inputs.push(input(format!("{}|TAIL{:04}",raw,(i%8)*4+1),SOURCE));
    }
    assert_parity(&ps,&[],&inputs);ps.reverse();assert_parity(&ps,&[],&inputs);
    let mut overlap=vec![template("two",SOURCE,"X|",";",4096),template("one",SOURCE,"X|",";",4096)];
    let xs=[input("X|value;",SOURCE),input("X|bad;extra",SOURCE)];
    assert_parity(&overlap,&[],&xs);overlap.reverse();assert_parity(&overlap,&[],&xs);
    for mode in STRATEGIES{
        let ix=Index::build(&overlap,&[],limits(2),mode).unwrap();
        let row=ix.observe(&xs[0],true).unwrap();
        assert_eq!(row.result["outcome"],"ambiguous_parser");
        assert_eq!(row.result["matched_parsers"].as_array().unwrap().len(),2);
    }
}
#[test]
fn resource_errors_and_graph_uncertainty_never_pruned(){
    let mut ps=vec![template("good",SOURCE,"X|",";",4096),template("tiny",SOURCE,"Z|","",3)];
    let raw=input("X|value;",SOURCE);
    assert_parity(&ps,&[],&[input("X|value;",SOURCE)]);
    for mode in STRATEGIES{
        let ix=Index::build(&ps,&[],limits(2),mode).unwrap();
        let r=ix.observe(&raw,true).unwrap();assert_eq!(r.result["diagnostics"],json!(["parser.resource"]));assert_eq!(r.evaluated,2);
    }
    ps.reverse();assert_parity(&ps,&[],&[input("X|value;",SOURCE)]);
    let b=strict(include_str!("../../schemas/f07/fixtures/graph-bundle.json").as_bytes()).unwrap();
    let components=b["artifact"]["parser_components"].as_array().unwrap();
    let ir=b["artifact"]["parsers"].as_array().unwrap().iter().find(|v|v["codec"]=="component-graph").unwrap();
    let mut rule=ir.clone();let old:Ref=decode(rule.as_object_mut().unwrap().remove("ref").unwrap()).unwrap();
    rule["format"]=json!(parser_graph::FORMAT);rule["id"]=json!(old.id);rule["version"]=json!(old.version);
    rule["source"]=json!(SOURCE);rule["execution_limits"]["max_work"]=json!(1);
    let ps=vec![template("good",SOURCE,"X|",";",4096),lower(rule)];
    assert_parity(&ps,components,&[input("X|value;",SOURCE)]);
    for mode in STRATEGIES{
        let ix=Index::build(&ps,components,limits(2),mode).unwrap();
        let row=ix.observe(&raw,true).unwrap();assert_eq!(row.result["outcome"],"parser_error");
        assert_eq!(row.result["diagnostics"],json!(["parser.graph.resource.work"]));assert_eq!(row.evaluated,2);
        assert_eq!(row.result["matched_parsers"].as_array().unwrap().len(),1);
    }
}
#[test]
fn absence_of_proof_and_json_decode_diagnostic(){
    let ps=vec![template("no.literal",SOURCE,"","",4096),
        lower(native_source("bare","ordered-kv",SOURCE,vec![cap("head",true)])),
        ordered_rule("optional",SOURCE,"maybe",false),json_rule("decoded",SOURCE,"x")];
    let inputs=[input("single",SOURCE),input("single maybe=value",SOURCE),input(r#"{"\u006bind":"x","value":null}"#,SOURCE),
        input(r#"{"kind":"x","kind":"x","value":"v"}"#,SOURCE)];
    assert_parity(&ps,&[],&inputs);
    for mode in STRATEGIES{
        let ix=Index::build(&ps,&[],limits(4),mode).unwrap();
        assert_eq!(ix.observe(&inputs[0],true).unwrap().result["outcome"],"ambiguous_parser");
        let row=ix.observe(&inputs[2],true).unwrap();
        assert!(row.result["matched_parsers"].as_array().unwrap().iter().any(|r|r["id"]=="decoded"));
    }
    let ps=vec![json_rule("j",SOURCE,"x")];let xs=[input("{bad}",SOURCE),input("[]",SOURCE),input("{}",SOURCE)];
    assert_parity(&ps,&[],&xs);
    let ix=Index::build(&ps,&[],limits(1),Strategy::Hybrid).unwrap();
    assert_eq!(ix.observe(&xs[0],true).unwrap().result["diagnostics"],json!(["parser.decode"]));
}
#[test]
fn index_capacity_degrades_atomically_and_scope_is_pinned(){
    let (ps,rows)=population(32,false);
    for lim in [
        IndexLimits{max_states:1,..limits(32)},IndexLimits{max_pattern_bytes:1,..limits(32)},
        IndexLimits{max_json_pins:1,..limits(32)},IndexLimits{max_scan_bytes:1,..limits(32)}
    ]{
        for mode in STRATEGIES{
            let ix=Index::build(&ps,&[],lim,mode).unwrap();
            let x=&rows[5];let f=ix.observe(x,false).unwrap();let o=ix.observe(x,true).unwrap();
            assert_eq!(f.result,o.result);assert_eq!(f.evaluated,o.evaluated);assert!(!o.used_index);
        }
    }
    assert!(Index::build(&ps,&[],IndexLimits{max_rules:31,..limits(32)},Strategy::Aho).is_err());
    // Failure in an earlier source must not retain a partially built table
    // or exhaust another source's unused capacity.
    let scoped=vec![template("overflow","a.bad","LONG-PATTERN|",";",4096),template("ok","z.good","Q|",";",4096)];
    let index=Index::build(&scoped,&[],IndexLimits{max_pattern_bytes:3,..limits(2)},Strategy::Hybrid).unwrap();
    assert_eq!(index.stats.disabled_sources,1);
    assert!(!index.observe(&input("LONG-PATTERN|v;","a.bad"),true).unwrap().used_index);
    assert!(index.observe(&input("Q|v;","z.good"),true).unwrap().used_index);
    let ps=vec![template("a",SOURCE,"P|",";",4096),template("b","other.source","P|",";",4096)];
    assert_parity(&ps,&[],&[input("P|data;",SOURCE),input("P|data;","other.source"),input("P|data;","missing.source")]);
}
#[test]
fn ac_suffix_links_and_prefix_terminal_overlap(){
    let patterns=vec![(b"aba".to_vec(),0),(b"ba".to_vec(),1),(b"ab".to_vec(),2),(b"baba".to_vec(),3)];
    let ac=Automaton::build(&patterns,100,true).unwrap();let mut m=Marks::new(4);ac.mark(b"xababax",&mut m);
    assert_eq!(m.positions(&[0,1,2,3]),vec![0,1,2,3]);
    let trie=Automaton::build(&[(b"a".to_vec(),0),(b"ab".to_vec(),1),(b"x".to_vec(),2)],100,false).unwrap();
    let mut m=Marks::new(3);trie.mark(b"abc",&mut m);assert_eq!(m.positions(&[0,1,2]),vec![0,1]);
}
#[test]
fn larger_standalone_populations_do_not_relax_bundle_limits(){
    for n in [128,512,2048]{
        let (ps,rows)=population(n,false);
        assert_parity(&ps,&[],&rows[..24]);
    }
    // Rehash a well-formed 33-rule preview and attempt the actual operational
    // loader: the structural admission ceiling remains 32, regardless of the
    // larger independent in-memory benchmark cap.
    let sources:Vec<V>=(0..33).map(|i|{
        let mut v=native_source(&format!("preview.{i}"),"literal-template",SOURCE,vec![cap("value",true)]);
        v["template"]=json!({"parts":[{"literal":format!("P{i}|"),"key":"value","mode":"token","words":1}],"suffix":";"});
        v
    }).collect();
    let artifacts:Vec<V>=sources.iter().cloned().map(|mut v|{
        let d=digest(&v);let o=v.as_object_mut().unwrap();
        let id=o.remove("id").unwrap();let version=o.remove("version").unwrap();o.remove("format");
        o.insert("ref".to_owned(),json!({"id":id,"version":version,"digest":d}));v
    }).collect();
    let preview=json!({"format":PARSER_PREVIEW,"parser_extension":TEMPLATE_EXTENSION,
        "rules_digest":digest(&json!(sources)),"artifact_digest":digest(&json!(artifacts)),"parsers":artifacts});
    assert!(load_preview_all(preview).is_err());
}

fn median(values:&[u64])->u64{
    let mut x=values.to_vec();x.sort_unstable();x[x.len()/2]
}
fn nanos(t:Instant)->u64{u64::try_from(t.elapsed().as_nanos()).unwrap()}
fn measure_eval(index:&Index<'_>,rows:&[Input],indexed:bool)->(u64,usize,usize,BTreeMap<String,usize>){
    let mut calls=0;let mut used=0;let mut outcomes=BTreeMap::new();let t=Instant::now();
    for row in rows{
        let observed=index.observe(black_box(row),indexed).unwrap();
        calls+=observed.evaluated;used+=usize::from(observed.used_index);
        *outcomes.entry(observed.result["outcome"].as_str().unwrap().to_owned()).or_insert(0)+=1;
        black_box(observed.result);
    }
    (nanos(t),calls,used,outcomes)
}
fn measure_selection(index:&Index<'_>,rows:&[Input],decoded:&[Option<Obj>],indexed:bool)->(u64,usize){
    // Repeat only this fast path to get useful clock resolution. Excludes
    // input identity/strict JSON decoding and the complete parser evaluator.
    const REPEATS:usize=16;
    let mut calls=0;let start=Instant::now();
    for _ in 0..REPEATS{
        for (x,jr) in rows.iter().zip(decoded){
            let selected=index.selection(black_box(x.raw.as_bytes()),&x.source,jr.as_ref(),indexed);
            calls+=selected.positions.len();black_box(selected.positions);
        }
    }
    (nanos(start)/REPEATS as u64,calls/REPEATS)
}
fn bench_case(ps:&[Parser],components:&[V],rows:&[Input])->V{
    const ROUNDS:usize=3;
    let mut report=Map::new();
    let decoded:Vec<_>=rows.iter().map(decoded_record).collect();
    for strategy in STRATEGIES{
        let start=Instant::now();
        let index=Index::build(ps,components,limits(ps.len()),strategy).unwrap();
        let build=nanos(start);
        // Exact untimed comparison with authoritative exhaustive execution
        // and the same cached-source baseline, for every observed input.
        for x in rows{
            let reference=parser_preview_result(parse_input(ps,components,x).unwrap());
            let full=index.observe(x,false).unwrap();
            let selected=index.observe(x,true).unwrap();
            assert_eq!(reference,full.result);
            assert_eq!(reference,selected.result);
        }
        let mut full_ns=vec![];let mut index_ns=vec![];let mut full_sel=vec![];let mut index_sel=vec![];
        let mut full_calls=0;let mut index_calls=0;let mut index_used=0;let mut outcomes=BTreeMap::new();
        for round in 0..ROUNDS {
            let (full,selected)=if round%2==0{
                (measure_eval(&index,rows,false),measure_eval(&index,rows,true))
            }else{
                let selected=measure_eval(&index,rows,true);let full=measure_eval(&index,rows,false);(full,selected)
            };
            assert_eq!(full.3,selected.3);assert!(selected.1<=full.1);
            if round==0{full_calls=full.1;index_calls=selected.1;index_used=selected.2;outcomes=full.3.clone();}
            else{assert_eq!((full_calls,index_calls,index_used), (full.1,selected.1,selected.2));assert_eq!(outcomes,full.3);}
            full_ns.push(full.0);index_ns.push(selected.0);
            let (f,o)=if round%2==0{
                (measure_selection(&index,rows,&decoded,false),measure_selection(&index,rows,&decoded,true))
            }else{
                let o=measure_selection(&index,rows,&decoded,true);let f=measure_selection(&index,rows,&decoded,false);(f,o)
            };
            assert_eq!((f.1,o.1),(full_calls,index_calls));
            full_sel.push(f.0);index_sel.push(o.0);
        }
        // Avoid recording input data or parser identity, only shape and exact
        // equality confirmation, counts and local measured elapsed times.
        report.insert(strategy.name().to_owned(),json!({
            "build_ns":build,"index":index.stats,
            "full_evaluations":full_calls,"indexed_evaluations":index_calls,"used_index_rows":index_used,
            "full_eval_batch_ns":full_ns,"indexed_eval_batch_ns":index_ns,
            "full_selection_batch_ns":full_sel,"indexed_selection_batch_ns":index_sel,
            "median_full_eval_batch_ns":median(&full_ns),"median_indexed_eval_batch_ns":median(&index_ns),
            "median_full_selection_batch_ns":median(&full_sel),"median_indexed_selection_batch_ns":median(&index_sel),
            "outcomes":outcomes,"exact_parity":true
        }));
    }
    json!({"rule_count":ps.len(),"rows":rows.len(),"rounds":ROUNDS,"selection_repeats_per_round":16,
        "limits":limits(ps.len()),"strategies":report})
}

#[test]
#[ignore="explicit synthetic release-mode benchmark; no deployment"]
fn benchmark_native_candidate_index(){
    assert!(!cfg!(debug_assertions),"run this experiment with cargo test --release");
    let mut results=Map::new();
    // 32 is the deployed representation ceiling. 128/512/2048 are
    // independently shape-validated standalone borrowed arrays, never admitted IR.
    for n in [32,128,512,2048]{
        let (ps,rows)=population(n,false);
        results.insert(format!("varied-{n}"),bench_case(&ps,&[],&rows));
    }
    for n in [32,512,2048]{
        let (ps,rows)=population(n,true);
        results.insert(format!("overlap-{n}"),bench_case(&ps,&[],&rows));
    }
    // One admitted graph parser mixed with varied synthetic legacy grammars.
    // Every observation still evaluates the graph, even when no success fact
    // could match; resource and ambiguity diagnostics are not suppressed.
    let b=Bundle::load(strict(include_str!("../../schemas/f07/fixtures/graph-bundle.json").as_bytes()).unwrap()).unwrap();
    let Bundle{a,..}=b;
    let mut graphs=a.parsers.into_iter().filter(|p|p.codec==Codec::ComponentGraph);
    let graph=graphs.next().unwrap();let source=graph.source.clone();
    let (mut ps,valid)=varied(31,&source);ps.push(graph);
    let mut rows=vec![];
    for i in 0..256{
        let raw=if i%8==0{"IN:{\"family\":\"invoice\",\"timestamp\":\"2026-03-10T11:15:00+01:00\",\"op\":\"read\",\"data\":\"demo-7,doc-12,2048\"}".to_owned()}
        else if i%8==1{format!("unknown-{i}")}else{valid[(i*7919+13)%valid.len()].clone()};
        rows.push(input(raw,&source));
    }
    results.insert("mixed-graph-32".to_owned(),bench_case(&ps,a.parser_components.as_deref().unwrap(),&rows));
    println!("A73_NATIVE_MEASUREMENTS {}",json!({"format":"ares.experiment.native-candidate-index/1",
        "profile":"release-test-only","architecture":std::env::consts::ARCH,"operational_ir_rule_ceiling":32,
        "case_type":"synthetic standalone arrays beyond 32 not deployable","cases":results}));
}
