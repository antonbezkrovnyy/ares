#[cfg(test)]
mod candidate_index;
mod parser_graph;
mod evaluate_stream;
mod normalization_primitives;
mod normalization_chain;
mod normalization_preview;
mod taxonomy_preview;
use chrono::{DateTime, Datelike, FixedOffset, NaiveDate, TimeZone, Utc};
use regex::Regex;
use serde::{
    de::{self, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use serde_json::{json, Map, Value as V};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    io::{self, Read},
    sync::LazyLock,
};

const MAX_INT: u64 = 9007199254740991;
const MAX_INPUT: usize = 4096;
const MAX_FILE: u64 = 8 * 1024 * 1024;
const VERSION: &str = "1.0.0";
const TEMPLATE_EXTENSION: &str = "1.1.0";
const NORMALIZATION_EXTENSION: &str = "1.1.0";
const CHAIN_EXTENSION: &str = "1.2.0";
const CHAIN_OUTPUT_SCHEMA: &str = "1.2.0";
const CHAIN_VALIDATOR_VERSION: &str = "1.3.0";
const TAXONOMY_EXTENSION: &str = "1.1.0";
const MODULE_OUTPUT_SCHEMA: &str = "1.1.0";
const TAXONOMY_MULTI_FORMAT: &str = "ares.taxonomy/1.1.0";
const MODULE_FORMAT: &str = "ares.taxonomy.module/1.0.0";
const PARSER_PREVIEW: &str = "ares.ir.parser-preview/1.0.0";
type Res<T> = Result<T, &'static str>;
type Obj = BTreeMap<String, V>;
fn check(test: bool, msg: &'static str) -> Res<()> {
    if test {
        Ok(())
    } else {
        Err(msg)
    }
}
static TOKEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9_.-]{0,95}$").unwrap());
static VER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$").unwrap());
static UUID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$").unwrap()
});
static STAMP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(Z|[+-][0-9]{2}:[0-9]{2})$")
        .unwrap()
});
static UINT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(0|[1-9][0-9]*)$").unwrap());
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn digest(v: &V) -> String {
    hex(&Sha256::digest(
        serde_json_canonicalizer::to_vec(v).expect("checked JSON"),
    ))
}
fn is_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
}

// Strict F01 profile: do not allow serde_json's default last-key-wins or floating numbers.
struct Strict(V);
impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct SV;
        impl<'de> Visitor<'de> for SV {
            type Value = Strict;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                write!(f, "restricted JSON")
            }
            fn visit_bool<E: de::Error>(self, x: bool) -> Result<Strict, E> {
                Ok(Strict(json!(x)))
            }
            fn visit_i64<E: de::Error>(self, x: i64) -> Result<Strict, E> {
                if x.unsigned_abs() <= MAX_INT {
                    Ok(Strict(json!(x)))
                } else {
                    Err(E::custom("integer range"))
                }
            }
            fn visit_u64<E: de::Error>(self, x: u64) -> Result<Strict, E> {
                if x <= MAX_INT {
                    Ok(Strict(json!(x)))
                } else {
                    Err(E::custom("integer range"))
                }
            }
            fn visit_str<E: de::Error>(self, x: &str) -> Result<Strict, E> {
                Ok(Strict(json!(x)))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Strict, E> {
                Ok(Strict(V::Null))
            }
            fn visit_none<E: de::Error>(self) -> Result<Strict, E> {
                Ok(Strict(V::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Strict, A::Error> {
                let mut v = vec![];
                while let Some(x) = a.next_element::<Strict>()? {
                    v.push(x.0);
                }
                Ok(Strict(V::Array(v)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Strict, A::Error> {
                let mut v = Map::new();
                while let Some((k, x)) = a.next_entry::<String, Strict>()? {
                    if v.insert(k, x.0).is_some() {
                        return Err(de::Error::custom("duplicate key"));
                    }
                }
                Ok(Strict(V::Object(v)))
            }
        }
        d.deserialize_any(SV)
    }
}
fn depth(v: &V, d: usize) -> bool {
    if d > 64 {
        return false;
    }
    match v {
        V::Object(m) => m.values().all(|x| depth(x, d + 1)),
        V::Array(a) => a.iter().all(|x| depth(x, d + 1)),
        _ => true,
    }
}
// serde_json classifies lexical "-0" as f64, but the F01 safe-integer
// profile accepts that integer spelling (canonical form is "0"). Rewrite
// only a complete numeric token outside JSON strings; decimals/exponents
// remain unchanged and rejected by Strict. Keep length/offsets unchanged.
fn normalize_negative_zero(s: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    let mut output = std::borrow::Cow::Borrowed(s);
    let mut in_string = false;
    let mut escaped = false;
    for (i, &b) in s.iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        if b == b'"' {
            in_string = true;
        } else if b == b'-'
            && s.get(i + 1) == Some(&b'0')
            && (i == 0 || matches!(s[i - 1], b' ' | b'\t' | b'\r' | b'\n' | b'[' | b',' | b':'))
            && (i + 2 == s.len()
                || matches!(s[i + 2], b' ' | b'\t' | b'\r' | b'\n' | b']' | b'}' | b','))
        {
            output.to_mut()[i] = b' ';
        }
    }
    output
}
fn strict(s: &[u8]) -> Res<V> {
    let normalized = normalize_negative_zero(s);
    let v = serde_json::from_slice::<Strict>(&normalized)
        .map_err(|_| "json.invalid")?
        .0;
    check(depth(&v, 0), "json.depth")?;
    Ok(v)
}
fn file(path: &str) -> Res<V> {
    let f = fs::File::open(path).map_err(|_| "file.open")?;
    read(f)
}
fn read(r: impl Read) -> Res<V> {
    let mut b = vec![];
    r.take(MAX_FILE + 1)
        .read_to_end(&mut b)
        .map_err(|_| "file.read")?;
    check(b.len() as u64 <= MAX_FILE, "file.resource")?;
    strict(&b)
}
fn decode<T: serde::de::DeserializeOwned>(v: V) -> Res<T> {
    serde_json::from_value(v).map_err(|_| "schema.invalid")
}
fn shape(v: &V, keys: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|m| m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k)))
}
fn unique<'a>(xs: impl Iterator<Item = &'a str>) -> bool {
    let mut set = BTreeSet::new();
    xs.into_iter().all(|x| set.insert(x))
}
fn size(n: usize) -> bool {
    (1..=32).contains(&n)
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Ref {
    id: String,
    version: String,
    digest: String,
}
impl Ref {
    fn valid(&self) -> bool {
        TOKEN.is_match(&self.id) && VER.is_match(&self.version) && is_digest(&self.digest)
    }
}
#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum Codec {
    JsonObject,
    OrderedKv,
    LiteralTemplate,
    ComponentGraph,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    name: String,
    key: String,
    required: bool,
}
#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum CaptureMode { Token, Uint, Ipv4, Hex, Words }
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TemplatePart { literal: String, key: String, mode: CaptureMode, words: usize }
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Template { parts: Vec<TemplatePart>, suffix: String }
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Parser {
    #[serde(rename = "ref")]
    r: Ref,
    source: String,
    capture_schema: String,
    codec: Codec,
    max_bytes: usize,
    discriminators: BTreeMap<String, String>,
    captures: Vec<Capture>,
    template: Option<Template>,
    graph: Option<V>,
    execution_limits: Option<parser_graph::Limits>,
}
#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum Op {
    NonemptyString,
    UtcTimestamp,
    UintBytes,
    UintPort,
    UintCount,
    SyslogYearTimestamp,
    Enum,
}
impl Op {
    fn name(&self) -> &'static str {
        match self {
            Self::NonemptyString => "nonempty-string",
            Self::UtcTimestamp => "utc-timestamp",
            Self::UintBytes => "uint-bytes",
            Self::UintPort => "uint-port",
            Self::UintCount => "uint-count",
            Self::SyslogYearTimestamp => "syslog-year-timestamp",
            Self::Enum => "enum",
        }
    }
    const ALL: [Self; 7] = [Self::NonemptyString, Self::UtcTimestamp, Self::UintBytes,
        Self::UintPort, Self::UintCount, Self::SyslogYearTimestamp, Self::Enum];

    fn metadata(&self) -> Res<&'static normalization_primitives::Primitive> {
        normalization_primitives::primitive(self.name())
    }
}

fn validate_normalization_catalog() -> Res<()> {
    let names: Vec<_> = Op::ALL.iter().map(Op::name).collect();
    normalization_primitives::validate(&names, MAX_INPUT, MAX_INT, 32)
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Field {
    name: String,
    capture: String,
    operation: Op,
    required: bool,
    unit: Option<String>,
    mapping: BTreeMap<String, String>,
    #[serde(rename = "type")]
    typ: String,
    steps: Option<Vec<normalization_chain::Step>>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Norm {
    #[serde(rename = "ref")]
    r: Ref,
    parser: Ref,
    capture_schema: String,
    fields: Vec<Field>,
    chain_policy: Option<normalization_chain::Policy>,
    primitive_catalog: Option<normalization_chain::CatalogPin>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Condition {
    field: String,
    equals: String,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Core {
    event_time: String,
    action: String,
    subject: String,
    object: String,
}
impl Core {
    fn pairs(&self) -> [(&str, &str); 4] {
        [
            ("event_time", &self.event_time),
            ("action", &self.action),
            ("subject", &self.subject),
            ("object", &self.object),
        ]
    }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModuleField {
    name: String,
    field: String,
    #[serde(rename = "type")]
    typ: String,
    unit: Option<String>,
    required: bool,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Module {
    id: String,
    version: String,
    fields: Vec<ModuleField>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SemanticSlot { name: String, #[serde(rename = "type")] typ: String, unit: Option<String> }
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DefinitionField { name: String, slot: String, required: bool, description: String }
#[derive(Debug, Deserialize)]
#[serde(tag="op", rename_all="kebab-case", deny_unknown_fields)]
enum ModulePredicate { Present{slot:String}, Equals{slot:String,value:V} }
impl ModulePredicate {
    fn slot(&self)->&str { match self { Self::Present{slot}|Self::Equals{slot,..}=>slot } }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Applicability { all_of: Vec<ModulePredicate> }
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModuleDefinition {
    #[serde(rename="ref")] r: Ref,
    description: String, slots: Vec<SemanticSlot>, fields: Vec<DefinitionField>, applicability: Applicability,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SlotBinding { slot:String, field:String }
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModuleBinding { module_ref: Ref, required: bool, bindings: Vec<SlotBinding> }
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tax {
    #[serde(rename = "ref")]
    r: Ref,
    normalization: Ref,
    class_id: String,
    class_version: String,
    condition: Condition,
    core: Core,
    module: Option<Module>,
    modules: Option<Vec<ModuleBinding>>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    parsers: Vec<Parser>,
    normalizers: Vec<Norm>,
    taxonomies: Vec<Tax>,
    module_definitions: Option<Vec<ModuleDefinition>>,
    parser_components: Option<Vec<V>>,
    parser_graph_dispatch: Option<V>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: String,
    bundle_id: String,
    compiler_version: String,
    ir_version: String,
    runtime_version: String,
    input_schema: String,
    output_schema: String,
    rules_digest: String,
    examples_digest: String,
    validation_digest: String,
    validator_version: String,
    artifact_digest: String,
    limits: V,
    extensions: V,
    previous_bundle_id: Option<String>,
}
struct Bundle {
    m: Manifest,
    a: Artifact,
}
impl Bundle {
    fn load(v: V) -> Res<Self> {
        check(shape(&v, &["manifest", "artifact"]), "bundle.shape")?;
        check(
            serde_json_canonicalizer::to_vec(&v)
                .map_err(|_| "bundle.shape")?
                .len()
                <= 256 * 1024,
            "bundle.resource",
        )?;
        let mut mv = v["manifest"].clone();
        check(mv.get("previous_bundle_id").is_some(), "manifest.shape")?;
        let m: Manifest = decode(mv.clone())?;
        check(
            m.format == "ares.ir.manifest/1.0.0"
                && [
                    &m.compiler_version,
                    &m.ir_version,
                    &m.runtime_version,
                    &m.input_schema,
                ]
                .iter()
                .all(|x| x.as_str() == VERSION),
            "manifest.version",
        )?;
        check(
            [
                &m.bundle_id,
                &m.rules_digest,
                &m.examples_digest,
                &m.validation_digest,
                &m.artifact_digest,
            ]
            .iter()
            .all(|x| is_digest(x))
                && m.previous_bundle_id.as_ref().is_none_or(|x| is_digest(x)),
            "manifest.digest",
        )?;
        check(
            m.limits == json!({"max_input_bytes":4096,"max_rules_per_domain":32,"max_fields":32}),
            "manifest.compatibility",
        )?;
        mv.as_object_mut().unwrap().remove("bundle_id");
        check(
            digest(&mv) == m.bundle_id && digest(&v["artifact"]) == m.artifact_digest,
            "bundle.digest",
        )?;
        validate_normalization_catalog()?;
        let a: Artifact = decode(v["artifact"].clone())?;
        let mut normalization_extension=VERSION;
        for f in a.normalizers.iter().flat_map(|n|n.fields.iter()){
            if f.operation.metadata()?.ir_extension==NORMALIZATION_EXTENSION{normalization_extension=NORMALIZATION_EXTENSION;}
        }
        let chain=a.normalizers.iter().any(|n|n.chain_policy.is_some());
        if chain{normalization_extension=CHAIN_EXTENSION;}
        let multi = a.taxonomies.iter().any(|t|t.modules.is_some());
        let graph=parser_extension(&a.parsers)==parser_graph::EXTENSION;
        check(graph==a.parser_components.is_some()&&graph==a.parser_graph_dispatch.is_some()
            && graph==v["artifact"].get("parser_components").is_some()&&graph==v["artifact"].get("parser_graph_dispatch").is_some(),"parser.graph.components_presence")?;
        if graph{
            let dispatch=parser_graph::dispatch_plan(&a.parsers,a.parser_components.as_deref().ok_or("parser.graph.components_presence")?)?;
            check(a.parser_graph_dispatch.as_ref()==Some(&dispatch),"parser.graph.dispatch")?;
        }
        check(multi == a.module_definitions.is_some() && multi == v["artifact"].get("module_definitions").is_some(), "module.definitions_presence")?;
        check(m.extensions == json!({"parser": parser_extension(&a.parsers),
            "normalization": normalization_extension,
            "taxonomy": if multi { TAXONOMY_EXTENSION } else { VERSION }}), "manifest.compatibility")?;
        check(m.output_schema == if chain {CHAIN_OUTPUT_SCHEMA} else if multi { MODULE_OUTPUT_SCHEMA } else { VERSION }, "manifest.output_schema")?;
        check(m.validator_version == if chain {CHAIN_VALIDATOR_VERSION} else if graph {parser_graph::EXTENSION} else if multi { TAXONOMY_EXTENSION } else { VERSION }, "manifest.validator_version")?;
        let mut rs = v["artifact"].clone();
        let mut groups=vec![("parsers","parser"),("normalizers","normalization"),("taxonomies","taxonomy")];
        if multi {groups.push(("module_definitions","taxonomy.module"));}
        if graph {groups.push(("parser_components","parser.component"));rs.as_object_mut().unwrap().remove("parser_graph_dispatch");}
        for (arr, domain) in groups {
            for r in rs[arr].as_array_mut().unwrap() {
                let r = r.as_object_mut().unwrap();
                if domain == "parser" { check_template_presence(r)?; }
                let rr: Ref = decode(r.remove("ref").ok_or("rule.ref")?)?;
                check(rr.valid(), "rule.ref")?;
                let src_format = if domain=="taxonomy" {
                    let legacy=r.get("module"); let current=r.get("modules");
                    check(matches!((legacy,current),(Some(V::Object(_)),None)|(None,Some(V::Array(_)))),"taxonomy.module_shape")?;
                    if current.is_some() {TAXONOMY_MULTI_FORMAT.to_owned()} else {"ares.taxonomy/1.0.0".to_owned()}
                } else if domain=="taxonomy.module" { MODULE_FORMAT.to_owned() } else if domain=="parser.component" {parser_graph::COMPONENT_FORMAT.to_owned()}
                else if domain=="parser" && r.get("codec").and_then(V::as_str)==Some("component-graph"){parser_graph::FORMAT.to_owned()}
                else if domain=="normalization" && r.contains_key("chain_policy") {"ares.normalization/1.1.0".to_owned()} else { format!("ares.{domain}/1.0.0") };
                r.insert("format".into(), json!(src_format));
                r.insert("id".into(), json!(rr.id));
                r.insert("version".into(), json!(rr.version));
                if domain == "normalization" {
                    normalization_chain::validate_presence(r)?;
                    for f in r.get_mut("fields").unwrap().as_array_mut().unwrap() {
                        let f = f.as_object_mut().unwrap();
                        check(f.contains_key("unit"), "rule.unit")?;
                        f.remove("type");
                    }
                }
                if domain == "taxonomy" {
                    if let Some(module)=r.get("module") {
                        for f in module["fields"].as_array().unwrap() { check(f.get("unit").is_some(), "rule.unit")?; }
                    }
                }
                if domain=="taxonomy.module" {
                    for slot in r.get("slots").unwrap().as_array().unwrap() {check(slot.get("unit").is_some(),"module.unit")?;}
                }
                check(digest(&json!(r)) == rr.digest, "rule.digest")?;
            }
        }
        check(
            serde_json_canonicalizer::to_vec(&rs)
                .map_err(|_| "rules.shape")?
                .len()
                <= 128 * 1024,
            "rules.resource",
        )?;
        check(digest(&rs) == m.rules_digest, "rules.digest")?;
        a.validate()?;
        Ok(Self { m, a })
    }
}
fn printable(s: &str) -> bool { s.bytes().all(|b| (b' '..=b'~').contains(&b)) }
fn check_template_presence(r: &Map<String,V>) -> Res<()> {
    check(r.contains_key("template") == (r.get("codec").and_then(V::as_str) == Some("literal-template")), "parser.template_presence")?;
    let graph=r.get("codec").and_then(V::as_str)==Some("component-graph");
    check(graph==r.contains_key("graph")&&graph==r.contains_key("execution_limits"),"parser.graph.fields")
}
fn parser_extension(ps: &[Parser]) -> &'static str {
    if ps.iter().any(|p|p.codec==Codec::ComponentGraph){parser_graph::EXTENSION}else if ps.iter().any(|p| p.codec == Codec::LiteralTemplate) { TEMPLATE_EXTENSION } else { VERSION }
}
fn template_valid(t: &Template, p: &Parser) -> bool {
    size(t.parts.len()) && t.parts.len() == p.captures.len() && printable(&t.suffix)
        && t.suffix.len() + t.parts.iter().map(|part| part.literal.len()).sum::<usize>() <= p.max_bytes
        && t.parts.iter().zip(&p.captures).enumerate().all(|(i,(part,cap))| {
            let next = t.parts.get(i+1).map(|q| q.literal.as_str()).unwrap_or(&t.suffix);
            printable(&part.literal) && (i==0 || !part.literal.is_empty()) && part.key==cap.key && cap.required
                && if part.mode == CaptureMode::Words {
                    (2..=32).contains(&part.words) && (next.starts_with(' ') || (i+1==t.parts.len() && next.is_empty()))
                } else { part.words==1 }
        })
}
fn validate_parser(p: &Parser) -> Res<()> {
            check(
                TOKEN.is_match(&p.source)
                    && VER.is_match(&p.capture_schema)
                    && p.capture_schema == VERSION
                    && (1..=MAX_INPUT).contains(&p.max_bytes)
                    && size(p.captures.len())
                    && p.discriminators.len() <= 32,
                "parser.shape",
            )?;
            check(
                p.discriminators
                    .iter()
                    .all(|(k, v)| TOKEN.is_match(k) && v.chars().count() <= 128)
                    && p.captures.iter().all(|c| {
                        TOKEN.is_match(&c.name)
                            && TOKEN.is_match(&c.key)
                            && !p.discriminators.contains_key(&c.key)
                    }),
                "parser.field",
            )?;
            check(
                unique(p.captures.iter().map(|c| c.name.as_str()))
                    && unique(p.captures.iter().map(|c| c.key.as_str())),
                "parser.duplicate",
            )?;
            check(match p.codec {
                Codec::JsonObject => !p.discriminators.is_empty() && p.template.is_none(),
                Codec::OrderedKv => p.discriminators.is_empty() && p.captures[0].required && p.template.is_none(),
                Codec::LiteralTemplate => p.discriminators.is_empty() && p.template.as_ref().is_some_and(|t| template_valid(t,p)),
                Codec::ComponentGraph=>{parser_graph::validate_parser(p)?;true},
            }, "parser.codec")?;
    Ok(())
}
fn sorted_unique<'a>(xs: impl Iterator<Item=&'a str>) -> bool {
    let mut last:Option<&str>=None;
    for x in xs { if last.is_some_and(|p|p>=x) {return false;} last=Some(x); }
    true
}
fn description(s:&str)->bool {
    !s.trim().is_empty() && s.chars().count()<=512 && s.chars().all(|c| c>=' ' && c!='\u{7f}')
}
fn slot_type(typ:&str,unit:Option<&str>)->bool {
    match typ {"integer"=>unit.is_none()||unit==Some("bytes"),"string"|"timestamp"=>unit.is_none(),_=>false}
}
fn typed_module_value(typ:&str,value:&V)->bool {
    match typ {
        "integer"=>value.as_u64().is_some_and(|v|v<=MAX_INT),
        "string"=>value.as_str().is_some_and(|s|!s.is_empty()),
        "timestamp"=>value.as_str().is_some_and(|s|s.len()==20 && s.ends_with('Z') && STAMP.is_match(s)
            && &s[0..4]!="0000" && &s[17..19]!="60" && DateTime::parse_from_rfc3339(s).is_ok()),
        _=>false,
    }
}
fn validate_module_definition(d:&ModuleDefinition)->Res<()> {
    check(d.r.valid()&&description(&d.description)&&size(d.slots.len())&&size(d.fields.len())
        && d.applicability.all_of.len()<=32 && sorted_unique(d.slots.iter().map(|s|s.name.as_str()))
        && sorted_unique(d.fields.iter().map(|f|f.name.as_str()))
        && sorted_unique(d.applicability.all_of.iter().map(|p|p.slot())),"module.shape")?;
    check(d.slots.iter().all(|s|TOKEN.is_match(&s.name)&&slot_type(&s.typ,s.unit.as_deref())),"module.slot")?;
    check(d.fields.iter().all(|f|TOKEN.is_match(&f.name)&&description(&f.description)&&d.slots.iter().any(|s|s.name==f.slot)),"module.field")?;
    for pred in &d.applicability.all_of {
        let slot=d.slots.iter().find(|s|s.name==pred.slot()).ok_or("module.predicate")?;
        if let ModulePredicate::Equals{value,..}=pred {check(typed_module_value(&slot.typ,value),"module.predicate_type")?;}
    }
    Ok(())
}
fn validate_normalizer(n:&Norm,p:&Parser)->Res<()> {
    check(
        n.capture_schema == p.capture_schema
            && size(n.fields.len())
            && unique(n.fields.iter().map(|f| f.name.as_str())),
        "normalization.shape",
    )?;
    normalization_chain::validate(n)?;
    for f in &n.fields {
        let metadata = f.operation.metadata()?;
        check(
            TOKEN.is_match(&f.name)
                && p.captures.iter().any(|c| c.name == f.capture)
                && f.typ == metadata.output_type,
            "normalization.field",
        )?;
        check(
            f.unit.as_deref() == metadata.unit.as_deref(),
            "normalization.unit",
        )?;
        check(
            match metadata.parameters.as_str() {
                "exact-dictionary" => {
                    let entries = metadata.max_entries.ok_or("normalization.primitive_manifest")?;
                    let chars = metadata.max_key_characters.ok_or("normalization.primitive_manifest")?;
                    (1..=entries).contains(&f.mapping.len())
                        && f.mapping.iter().all(|(k, v)| {
                            !k.is_empty() && k.chars().count() <= chars && TOKEN.is_match(v)
                        })
                }
                "fixed-utc-offset" => f.mapping.len() == 1
                    && f.mapping.get("offset").and_then(|v| fixed_offset(v)).is_some(),
                "none" => f.mapping.is_empty(),
                _ => return Err("normalization.primitive_manifest"),
            },
            "normalization.mapping",
        )?;
    }
    Ok(())
}
impl Artifact {
    fn validate(&self) -> Res<()> {
        let (ps, ns, ts) = (&self.parsers, &self.normalizers, &self.taxonomies);
        let defs=self.module_definitions.as_deref().unwrap_or(&[]);
        let multi=ts.iter().any(|t|t.modules.is_some());
        check(multi==self.module_definitions.is_some() && (!multi || size(defs.len())),"module.definitions_presence")?;
        check(sorted_unique(defs.iter().map(|d|d.r.id.as_str())),"module.canonical_order")?;
        for d in defs {validate_module_definition(d)?;}
        let mut used_modules=BTreeSet::new();
        check(
            size(ps.len()) && size(ns.len()) && size(ts.len()),
            "rule.limit",
        )?;
        check(
            unique(
                ps.iter()
                    .map(|p| p.r.id.as_str())
                    .chain(ns.iter().map(|n| n.r.id.as_str()))
                    .chain(ts.iter().map(|t| t.r.id.as_str()))
                    .chain(defs.iter().map(|d|d.r.id.as_str())),
            ) && unique(ps.iter().map(|p|p.r.id.as_str())
              .chain(ns.iter().map(|n|n.r.id.as_str())).chain(ts.iter().map(|t|t.r.id.as_str()))
              .chain(defs.iter().map(|d|d.r.id.as_str())).chain(self.parser_components.as_deref().unwrap_or(&[]).iter().filter_map(|d|d["ref"]["id"].as_str()))),
            "rule.duplicate_id",
        )?;
        for p in ps { validate_parser(p)?; }
        check(
            unique(ns.iter().map(|n| n.parser.id.as_str())),
            "normalization.conflict",
        )?;
        for n in ns {
            let p = ps
                .iter()
                .find(|p| p.r == n.parser)
                .ok_or("dependency.parser")?;
            validate_normalizer(n,p)?;
        }
        for t in ts {
            let n = ns
                .iter()
                .find(|n| n.r == t.normalization)
                .ok_or("dependency.normalization")?;
            check(
                TOKEN.is_match(&t.class_id) && VER.is_match(&t.class_version)
                    && (t.module.is_some()!=t.modules.is_some()),
                "taxonomy.shape",
            )?;
            let field = |s: &str| {
                n.fields
                    .iter()
                    .find(|f| f.name == s)
                    .ok_or("dependency.semantic_field")
            };
            for (k, v) in t.core.pairs() {
                check(
                    field(v)?.typ
                        == if k == "event_time" {
                            "timestamp"
                        } else {
                            "string"
                        },
                    "dependency.type",
                )?;
            }
            let c = field(&t.condition.field)?;
            check(
                c.operation == Op::Enum && c.mapping.values().any(|v| v == &t.condition.equals),
                "dependency.condition",
            )?;
            if let Some(module)=&t.module {
                check(TOKEN.is_match(&module.id)&&VER.is_match(&module.version)&&size(module.fields.len())
                    && unique(module.fields.iter().map(|f|f.name.as_str())),"taxonomy.shape")?;
                for f in &module.fields {
                    let nf=field(&f.field)?;
                    check(TOKEN.is_match(&f.name)&&matches!(f.typ.as_str(),"integer"|"string")&&f.typ==nf.typ&&f.unit==nf.unit,"dependency.type")?;
                }
            } else if let Some(bindings)=&t.modules {
                check(size(bindings.len())&&sorted_unique(bindings.iter().map(|b|b.module_ref.id.as_str())),"module.canonical_order")?;
                let mut total_fields=0;
                for b in bindings {
                    let d=defs.iter().find(|m|m.r==b.module_ref).ok_or("dependency.module_definition")?;
                    used_modules.insert(d.r.id.as_str()); total_fields+=d.fields.len();
                    check(b.bindings.len()==d.slots.len()&&sorted_unique(b.bindings.iter().map(|x|x.slot.as_str())),"dependency.module_slots")?;
                    for (slot,bind) in d.slots.iter().zip(&b.bindings) {
                        let nf=field(&bind.field)?;
                        check(slot.name==bind.slot && nf.typ==slot.typ&&nf.unit==slot.unit,"dependency.module_type")?;
                    }
                }
                check(total_fields<=32,"module.field_limit")?;
            }
        }
        check(used_modules==defs.iter().map(|d|d.r.id.as_str()).collect::<BTreeSet<_>>(),"dependency.module_unused")?;
        Ok(())
    }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    installation_id: String,
    tenant_id: String,
    environment_id: String,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    raw: String,
    source: String,
    scope: V,
    observation_id: String,
}
impl Input {
    fn validate(&self) -> Res<()> {
        let s: Scope = decode(self.scope.clone())?;
        check(
            [
                &s.installation_id,
                &s.tenant_id,
                &s.environment_id,
                &self.observation_id,
            ]
            .iter()
            .all(|x| UUID.is_match(x))
                && TOKEN.is_match(&self.source),
            "input.identity",
        )
    }
}
fn result(outcome: &str, matched: &[Ref], diagnostics: &[String], event: V) -> V {
    json!({"outcome":outcome,"matched_parsers":matched,"diagnostics":diagnostics,"event":event})
}
fn ordered(raw: &str, p: &Parser) -> Option<Obj> {
    if raw
        .chars()
        .any(|c| (c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')) && c != ' ')
    {
        return None;
    }
    let parts: Vec<_> = raw.split(' ').collect();
    if parts.iter().any(|x| x.is_empty()) || parts[0].contains('=') {
        return None;
    }
    let mut rec = Obj::new();
    rec.insert(p.captures[0].key.clone(), json!(parts[0]));
    let mut i = 1;
    for c in &p.captures[1..] {
        let prefix = format!("{}=", c.key);
        if let Some(v) = parts.get(i).and_then(|x| x.strip_prefix(&prefix)) {
            if v.contains('=') {
                return None;
            }
            rec.insert(c.key.clone(), json!(v));
            i += 1;
        } else if c.required {
            return None;
        }
    }
    if i == parts.len() {
        Some(rec)
    } else {
        None
    }
}
fn word_span(raw: &str, n: usize) -> Option<usize> {
    let bytes = raw.as_bytes(); let mut i=0;
    for k in 0..n {
        let start=i;
        while i<bytes.len() && bytes[i]!=b' ' { i+=1; }
        if i==start { return None; }
        if k+1<n {
            if i==bytes.len() { return None; }
            while i<bytes.len() && bytes[i]==b' ' { i+=1; }
        }
    }
    Some(i)
}
fn template_capture(raw: &str, t: &Template) -> Option<Obj> {
    if !printable(raw) { return None; }
    let mut remaining=raw; let mut out=Obj::new();
    for (i,part) in t.parts.iter().enumerate() {
        remaining=remaining.strip_prefix(&part.literal)?;
        let next=t.parts.get(i+1).map(|p| p.literal.as_str()).unwrap_or(&t.suffix);
        let len=if part.mode==CaptureMode::Words { word_span(remaining,part.words)? }
            else if next.is_empty() { remaining.len() } else { remaining.find(next)? };
        let value=&remaining[..len];
        if value.is_empty() { return None; }
        if part.mode != CaptureMode::Words && value.bytes().any(|b| b==b' ') { return None; }
        let valid=match part.mode {
            CaptureMode::Token | CaptureMode::Words => true,
            CaptureMode::Uint => value.bytes().all(|b| b.is_ascii_digit()),
            CaptureMode::Ipv4 => {
                let pieces:Vec<_>=value.split('.').collect();
                pieces.len()==4 && pieces.iter().all(|v| !v.is_empty() && v.len()<=3 && (v.len()==1 || !v.starts_with('0')) && v.bytes().all(|b| b.is_ascii_digit()) && v.parse::<u8>().is_ok())
            },
            CaptureMode::Hex => value.strip_prefix("0x").is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_hexdigit())),
        };
        if !valid { return None; }
        out.insert(part.key.clone(),json!(value));
        remaining=&remaining[len..];
    }
    (remaining==t.suffix).then_some(out)
}
fn capture_path(p: &Parser, key: &str) -> Res<String> {
    Ok(format!("{}{}",match p.codec {Codec::JsonObject=>"/",Codec::OrderedKv=>"token:",Codec::LiteralTemplate=>"template:",Codec::ComponentGraph=>return parser_graph::capture_path(p,key)},key))
}
static OFFSET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[+-][0-9]{2}:[0-9]{2}\z").unwrap());
static SYSLOG_YEAR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +([0-9]{1,2}) +([0-9]{4}) +([0-9]{2}):([0-9]{2}):([0-9]{2})\z").unwrap());
fn fixed_offset(s:&str)->Option<FixedOffset> {
    if !OFFSET.is_match(s) || s=="-00:00" { return None; }
    let h=s[1..3].parse::<i32>().ok()?; let m=s[4..6].parse::<i32>().ok()?;
    if h>=24 || m>=60 { return None; }
    FixedOffset::east_opt((h*3600+m*60)*if s.starts_with('-') {-1} else {1})
}
fn syslog_year_timestamp(s:&str,mapping:&BTreeMap<String,String>)->Result<V,&'static str> {
    let c=SYSLOG_YEAR.captures(s).ok_or("timestamp_context_or_format")?;
    let month=["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"].iter().position(|x| *x==&c[1]).ok_or("timestamp_context_or_format")? as u32+1;
    let num=|i:usize| c[i].parse::<u32>().map_err(|_|"invalid");
    let year=num(3)?; if year==0 { return Err("invalid"); }
    let date=NaiveDate::from_ymd_opt(year as i32,month,num(2)?).ok_or("invalid")?;
    let local=date.and_hms_opt(num(4)?,num(5)?,num(6)?).ok_or("invalid")?;
    let off=mapping.get("offset").and_then(|x| fixed_offset(x)).ok_or("invalid")?;
    let utc=off.from_local_datetime(&local).single().ok_or("invalid")?.with_timezone(&Utc);
    if !(1..=9999).contains(&utc.year()) { return Err("invalid"); }
    Ok(json!(utc.format("%Y-%m-%dT%H:%M:%SZ").to_string()))
}
fn transform(v:&V,f:&Field)->Result<V,&'static str> {
    transform_op(v,&f.operation,&f.mapping)
}
fn transform_op(v: &V, op:&Op, mapping:&BTreeMap<String,String>) -> Result<V, &'static str> {
    if v.is_null() {
        return Err("null");
    }
    let s = v.as_str().ok_or("type")?;
    if s.is_empty() {
        return Err("empty");
    }
    match op {
        Op::NonemptyString => Ok(v.clone()),
        Op::Enum => mapping.get(s).map(|x| json!(x)).ok_or("unknown_enum"),
        Op::UintBytes | Op::UintPort | Op::UintCount => {
            if !UINT.is_match(s) {
                return Err(if s.starts_with('-') {
                    "range"
                } else {
                    "invalid"
                });
            }
            let n = s.parse::<u64>().map_err(|_| "range")?;
            if n > op.metadata()?.maximum.ok_or("normalization.primitive_manifest")? {
                return Err("range");
            }
            Ok(json!(n))
        }
        Op::SyslogYearTimestamp => syslog_year_timestamp(s,mapping),
        Op::UtcTimestamp => {
            if !STAMP.is_match(s) || s.ends_with("-00:00") {
                return Err("timestamp_context_or_format");
            }
            if &s[..4] == "0000" || &s[17..19] == "60" {
                return Err("invalid");
            }
            if !s.ends_with('Z') {
                let offset = &s[20..];
                if &offset[..2] >= "24" || &offset[3..] >= "60" {
                    return Err("invalid");
                }
            }
            let d = DateTime::parse_from_rfc3339(s)
                .map_err(|_| "invalid")?
                .with_timezone(&Utc);
            if !(1..=9999).contains(&d.year()) {
                return Err("invalid");
            }
            Ok(json!(d.format("%Y-%m-%dT%H:%M:%SZ").to_string()))
        }
    }
}
fn failure(o: &str, matched: &[Ref], d: &str) -> V {
    result(o, matched, &[d.to_owned()], V::Null)
}
type Caps<'a> = BTreeMap<&'a str,(Option<V>,String)>;
type Match<'a> = Result<(&'a Parser,Caps<'a>,Vec<Ref>),V>;
fn decoded_record(x:&Input)->Option<Obj>{
    strict(x.raw.as_bytes()).ok().and_then(|x|x.as_object().map(|m|
        m.iter().map(|(k,v)|(k.clone(),v.clone())).collect::<Obj>()))
}
fn parse_input<'a>(all:&'a [Parser],components:&[V],x:&Input)->Res<Match<'a>>{
    parse_input_with(all,x,|p,raw|parser_graph::run(p,components,raw))
}
fn parse_input_with<'a,F>(all:&'a[Parser],x:&Input,run_graph:F)->Res<Match<'a>>
where F:FnMut(&'a Parser,&str)->Res<V>{
    x.validate()?;
    let ps:Vec<_>=all.iter().filter(|p|p.source==x.source).collect();
    if ps.is_empty(){return Ok(Err(failure("unknown_format",&[],"parser.source")));}
    if x.raw.len()>MAX_INPUT{return Ok(Err(failure("parser_error",&[],"parser.resource")));}
    let jr=decoded_record(x);
    let all_json=ps.iter().all(|p|p.codec==Codec::JsonObject);
    // The deployed reference remains exhaustive. Candidate selection is an
    // isolated experiment over the same evaluator, not a runtime option.
    parse_candidates_with(ps.into_iter(),x,jr.as_ref(),all_json,run_graph)
}
#[cfg(test)]
fn parse_candidates<'a>(ps:impl IntoIterator<Item=&'a Parser>,components:&[V],x:&Input,jr:Option<&Obj>,all_json:bool)->Res<Match<'a>>{
    parse_candidates_with(ps,x,jr,all_json,|p,raw|parser_graph::run(p,components,raw))
}
fn parse_candidates_with<'a,F>(ps:impl IntoIterator<Item=&'a Parser>,x:&Input,jr:Option<&Obj>,all_json:bool,mut run_graph:F)->Res<Match<'a>>
where F:FnMut(&'a Parser,&str)->Res<V>{
        let mut hits = vec![];
        let mut errors = vec![];
        for p in ps {
            if x.raw.len() > p.max_bytes {
                errors.push("parser.resource".to_owned());
                continue;
            }
            if p.codec==Codec::ComponentGraph{
                let r=run_graph(p,&x.raw)?;
                match r["outcome"].as_str(){
                    Some("unique_match")=>{
                        let caps:Caps<'a>=p.captures.iter().map(|c|{
                            let row=&r["captures"][&c.name];(c.name.as_str(),(row.get("value").cloned(),row["path"].as_str().unwrap_or("").to_owned()))
                        }).collect();
                        hits.push((p,caps));
                    }
                    Some("parser_error")=>errors.extend(r["diagnostics"].as_array().ok_or("parser.graph.contract")?.iter().filter_map(V::as_str).map(str::to_owned)),
                    Some("unknown_format")=>{},
                    _=>return Err("parser.graph.contract"),
                }
                continue;
            }
            let rec = match p.codec {
                Codec::JsonObject => jr.cloned(),
                Codec::OrderedKv => ordered(&x.raw, p),
                Codec::LiteralTemplate => p.template.as_ref().and_then(|t| template_capture(&x.raw,t)),
                Codec::ComponentGraph=>None,
            };
            let Some(rec) = rec else { continue };
            if p.discriminators
                .iter()
                .any(|(k, v)| rec.get(k).and_then(V::as_str) != Some(v.as_str()))
            {
                continue;
            }
            if rec.keys().any(|k| {
                !p.discriminators.contains_key(k) && !p.captures.iter().any(|c| &c.key == k)
            }) || p.captures.iter().any(|c| {
                if let Some(v) = rec.get(&c.key) {
                    v.is_array() || v.is_object()
                } else {
                    c.required
                }
            }) {
                continue;
            }
            let caps: BTreeMap<_, _> = p
                .captures
                .iter()
                .map(|c| {
                    Ok((
                        c.name.as_str(),
                        (
                            rec.get(&c.key).cloned(),
                            capture_path(p,&c.key)?,
                        ),
                    ))
                })
                .collect::<Res<_>>()?;
            hits.push((p, caps));
        }
        let mut matched: Vec<_> = hits.iter().map(|(p, _)| p.r.clone()).collect();
        matched.sort_by(|a, b| (&a.id, &a.version).cmp(&(&b.id, &b.version)));
        if hits.len() > 1 {
            errors.insert(0, "parser.multiple".into());
            return Ok(Err(result("ambiguous_parser", &matched, &errors, V::Null)));
        }
        if !errors.is_empty() {
            return Ok(Err(result("parser_error", &matched, &errors, V::Null)));
        }
        if hits.is_empty() {
            return Ok(Err(failure(
                "unknown_format",
                &matched,
                if all_json && jr.is_none() {
                    "parser.decode"
                } else {
                    "parser.no_match"
                },
            )));
        }
        let (p,caps)=hits.pop().unwrap();
        Ok(Ok((p,caps,matched)))
}
fn parser_preview_result(result:Match<'_>)->V {
    match result {
        Err(mut v)=>{ let m=v.as_object_mut().unwrap(); m.remove("event"); m.insert("captures".into(),V::Null); v },
        Ok((p,caps,matched))=>{
            let values:Obj=caps.into_iter().map(|(k,(v,path))| {
                let c=match v {Some(v)=>json!({"state":"present","path":path,"value":v}), None=>json!({"state":"missing","path":path})}; (k.to_owned(),c)
            }).collect();
            json!({"outcome":"unique_match","matched_parsers":matched,"diagnostics":[],"parser":p.r,"capture_schema":p.capture_schema,"captures":values})
        }
    }
}
// A borrowed view of the exact validated parser list. Per-row scan and
// diagnostics remain exhaustive; only graph preparation gets reused.
struct PreparedParsers<'a>{parsers:&'a[Parser],graphs:BTreeMap<&'a str,parser_graph::PreparedGraph<'a>>}
impl<'a> PreparedParsers<'a>{
    fn new(parsers:&'a[Parser],components:&'a[V])->Res<Self>{
        let mut graphs=BTreeMap::new();
        for p in parsers{
            if p.codec==Codec::ComponentGraph{
                let graph=parser_graph::PreparedGraph::new(p,components)?;
                check(graphs.insert(p.r.id.as_str(),graph).is_none(),"parser.graph.reference")?;
            }
        }
        Ok(Self{parsers,graphs})
    }
    fn parse(&self,x:&Input)->Res<Match<'a>>{
        parse_input_with(self.parsers,x,|p,raw|self.graphs.get(p.r.id.as_str()).ok_or("parser.graph.contract")?.run_for(p,raw))
    }
    fn preview(&self,x:&Input)->Res<V>{Ok(parser_preview_result(self.parse(x)?))}
}
fn parser_preview_all(ps:&[Parser],components:&[V],x:&Input)->Res<V>{
    Ok(parser_preview_result(parse_input(ps,components,x)?))
}
#[cfg(test)]
fn parser_preview(ps:&[Parser],x:&Input)->Res<V>{parser_preview_all(ps,&[],x)}
#[derive(PartialEq,Eq)]
enum Application { Applicable, NotApplicable, Unknown }
fn application(d:&ModuleDefinition,b:&ModuleBinding,vals:&BTreeMap<&str,V>,diagnostics:&[String])->Application {
    let mut unknown=false;
    for p in &d.applicability.all_of {
        let slot=d.slots.iter().find(|s|s.name==p.slot()).unwrap();
        let field=&b.bindings.iter().find(|s|s.slot==p.slot()).unwrap().field;
        let Some(v)=vals.get(field.as_str()) else {
            if matches!(p,ModulePredicate::Present{..})&&diagnostics.contains(&format!("normalization.{field}.missing")) {return Application::NotApplicable;}
            unknown=true; continue;
        };
        if !typed_module_value(&slot.typ,v) {unknown=true;continue;}
        if let ModulePredicate::Equals{value,..}=p {if value!=v {return Application::NotApplicable;}}
    }
    if unknown {Application::Unknown} else {Application::Applicable}
}
fn module_path(id:&str,field:&str)->String {format!("module/{id}/{field}")}
fn module_rows(t:&Tax,defs:&[ModuleDefinition],vals:&BTreeMap<&str,V>,lineage:&mut Map<String,V>,
    l:impl Fn(&str)->V, diagnostics:&[String])->Res<Vec<V>> {
    let mut rows=vec![];
    for b in t.modules.as_ref().unwrap() {
        let d=defs.iter().find(|m|m.r==b.module_ref).unwrap();
        match application(d,b,vals,diagnostics) {
            Application::Unknown=>return Err("taxonomy.module_applicability_unknown"),
            Application::NotApplicable=>{if b.required {return Err("taxonomy.module_required_not_applicable");}continue;},
            Application::Applicable=>{},
        }
        let mut fields=Map::new();
        for f in &d.fields {
            let slot=d.slots.iter().find(|s|s.name==f.slot).unwrap();
            let field=&b.bindings.iter().find(|s|s.slot==f.slot).unwrap().field;
            let Some(v)=vals.get(field.as_str()) else {if f.required {return Err("taxonomy.module_missing_capability");}continue;};
            if !typed_module_value(&slot.typ,v) {return Err("taxonomy.module_missing_capability");}
            fields.insert(f.name.clone(),v.clone());
            let mut origin=l(field); origin["module_definition"]=json!(d.r);
            lineage.insert(module_path(&d.r.id,&f.name),origin);
        }
        if fields.is_empty() {return Err("taxonomy.module_empty");}
        rows.push(json!({"id":d.r.id,"version":d.r.version,"definition_ref":d.r,"fields":fields}));
    }
    Ok(rows)
}
fn semantic_lineage(event:&V)->Res<V> {
    let mut paths:BTreeMap<String,Option<&V>>=BTreeMap::new();
    for key in event["core"].as_object().ok_or("examples.lineage")?.keys() {paths.insert(format!("core.{key}"),None);}
    for row in event["modules"].as_array().ok_or("examples.lineage")? {
        let id=row["id"].as_str().ok_or("examples.lineage")?;
        for f in row["fields"].as_object().ok_or("examples.lineage")?.keys() {
            let definition=row.get("definition_ref");let path=if definition.is_some(){module_path(id,f)}else{format!("module.{f}")};
            check(paths.insert(path,definition).is_none(),"examples.lineage")?;
        }
    }
    let lineage=event["lineage"].as_object().ok_or("examples.lineage")?;
    check(lineage.len()==paths.len(),"examples.lineage")?;
    let mut result=Map::new();
    for (key,definition_ref) in paths {
        let row=lineage.get(&key).ok_or("examples.lineage")?;
        let mut keys=vec!["parser","capture","path","normalization","operation","taxonomy"];
        if definition_ref.is_some(){keys.push("module_definition");}
        if event["schema_version"]==CHAIN_OUTPUT_SCHEMA {keys.push("chain");}
        check(shape(row,&keys)&&["parser","normalization","taxonomy"].iter().all(|k|row[*k]==event[*k]),"examples.lineage")?;
        let mut projected=json!({"capture":row["capture"],"path":row["path"],"operation":row["operation"]});
        if let Some(r)=definition_ref {check(row["module_definition"]==*r,"examples.lineage")?;projected["module_definition"]=r.clone();}
        if event["schema_version"]==CHAIN_OUTPUT_SCHEMA {projected["chain"]=row["chain"].clone();}
        result.insert(key,projected);
    }
    Ok(json!(result))
}
type NormalizedValues<'a> = (BTreeMap<&'a str,V>,BTreeMap<&'a str,V>,Vec<String>,bool);
fn normalize_captures<'a>(p:&Parser,n:&'a Norm,caps:&Caps<'_>)->Res<NormalizedValues<'a>> {
    let mut vals = BTreeMap::new();
    let mut line = BTreeMap::new();
    let mut diagnostics = vec![];
    let mut required_fail = false;
    for f in &n.fields {
        let (v, path) = &caps[f.capture.as_str()];
        match v.as_ref().ok_or("missing").and_then(|v| normalization_chain::execute(n,f,v)) {
            Ok(v) => {
                vals.insert(f.name.as_str(), v);
                let mut origin=json!({"parser":p.r,"capture":f.capture,"path":path,"normalization":n.r,"operation":f.operation.name()});
                if n.chain_policy.is_some(){origin["chain"]=normalization_chain::lineage(n,f)?;}
                line.insert(f.name.as_str(),origin);
            }
            Err(reason) => {
                diagnostics.push(format!("normalization.{}.{reason}", f.name));
                required_fail |= f.required;
            }
        }
    }
    Ok((vals,line,diagnostics,required_fail))
}
impl Bundle {
    fn evaluate(&self,x:&Input)->Res<V> {
        self.evaluate_match(x,parse_input(&self.a.parsers,self.a.parser_components.as_deref().unwrap_or(&[]),x)?)
    }
    fn evaluate_match(&self,x:&Input,matched:Match<'_>)->Res<V>{
        let (p,caps,matched)=match matched {Ok(m)=>m,Err(v)=>return Ok(v)};
        let Some(n) = self.a.normalizers.iter().find(|n| n.parser == p.r) else {
            return Ok(failure(
                "normalization_error",
                &matched,
                "normalization.profile_missing",
            ));
        };
        if let Some(scope)=normalization_chain::scope(n) {
            if scope!=&x.scope {return Ok(failure("normalization_error",&matched,"normalization.chain_scope"));}
        }
        let (vals,line,mut diagnostics,required_fail)=normalize_captures(p,n,&caps)?;
        if required_fail {
            return Ok(result(
                "normalization_error",
                &matched,
                &diagnostics,
                V::Null,
            ));
        }
        let ts: Vec<_> = self
            .a
            .taxonomies
            .iter()
            .filter(|t| {
                t.normalization == n.r
                    && vals.get(t.condition.field.as_str()).and_then(V::as_str)
                        == Some(&t.condition.equals)
            })
            .collect();
        let reason = if ts.is_empty() {
            Some("taxonomy.no_class")
        } else if ts.len() > 1 {
            Some("taxonomy.multiple_classes")
        } else {
            let t = ts[0];
            if t.core.pairs().iter().any(|(_, f)| !vals.contains_key(f))
                || t.module.as_ref().is_some_and(|module|module.fields.iter().any(|f|f.required&&!vals.contains_key(f.field.as_str())))
            {
                Some("taxonomy.missing_capability")
            } else {
                None
            }
        };
        if let Some(reason) = reason {
            diagnostics.push(reason.into());
            return Ok(result("taxonomy_error", &matched, &diagnostics, V::Null));
        }
        let t = ts[0];
        let mut core = Map::new();
        let mut lineage = Map::new();
        let l = |f: &str| {
            let mut v = line[f].clone();
            v["taxonomy"] = json!(t.r);
            v
        };
        core.insert("class".into(), json!(t.class_id));
        lineage.insert("core.class".into(), l(&t.condition.field));
        for (k, f) in t.core.pairs() {
            core.insert(k.into(), vals[f].clone());
            lineage.insert(format!("core.{k}"), l(f));
        }
        let (schema_version,modules)=if let Some(module)=&t.module {
            let mut modfields=Map::new();
            for f in &module.fields {if let Some(v)=vals.get(f.field.as_str()) {modfields.insert(f.name.clone(),v.clone());lineage.insert(format!("module.{}",f.name),l(&f.field));}}
            (VERSION,vec![json!({"id":module.id,"version":module.version,"fields":modfields})])
        } else {
            match module_rows(t,self.a.module_definitions.as_deref().unwrap(),&vals,&mut lineage,l,&diagnostics) {
                Ok(rows)=>(MODULE_OUTPUT_SCHEMA,rows),
                Err(reason)=>{diagnostics.push(reason.into());return Ok(result("taxonomy_error",&matched,&diagnostics,V::Null));}
            }
        };
        let schema_version=if n.chain_policy.is_some(){CHAIN_OUTPUT_SCHEMA}else{schema_version};
        let event = json!({"scope":x.scope,"source":x.source,"observation_id":x.observation_id,"schema_version":schema_version,"rules_digest":self.m.rules_digest,"bundle_id":self.m.bundle_id,"parser":p.r,"capture_schema":p.capture_schema,"normalization":n.r,"taxonomy":t.r,"core":core,"class_version":t.class_version,"modules":modules,"lineage":lineage});
        Ok(result("complete", &matched, &diagnostics, event))
    }
    fn gate(&self, examples: V) -> Res<V> {
        check(
            serde_json_canonicalizer::to_vec(&examples)
                .map_err(|_| "examples.shape")?
                .len()
                <= 2 * 1024 * 1024,
            "examples.resource",
        )?;
        check(
            digest(&examples) == self.m.examples_digest,
            "examples.digest",
        )?;
        let a = examples.as_array().ok_or("examples.shape")?;
        check((1..=256).contains(&a.len()), "examples.limit")?;
        let mut ids = BTreeSet::new();
        let mut categories = BTreeSet::new();
        let mut checks = vec![];
        let mut module_coverage:BTreeMap<(String,String),BTreeSet<&str>>=BTreeMap::new();
        for t in &self.a.taxonomies { if let Some(bindings)=&t.modules {for b in bindings {module_coverage.insert((t.r.id.clone(),b.module_ref.id.clone()),BTreeSet::new());}} }
        for ex in a {
            check(
                shape(
                    ex,
                    &[
                        "id",
                        "category",
                        "raw",
                        "source",
                        "scope",
                        "observation_id",
                        "expected",
                    ],
                ),
                "examples.shape",
            )?;
            let id = ex["id"].as_str().ok_or("examples.id")?;
            let cat = ex["category"].as_str().ok_or("examples.category")?;
            check(
                TOKEN.is_match(id)
                    && ids.insert(id)
                    && matches!(cat, "positive" | "negative" | "boundary"),
                "examples.identity",
            )?;
            categories.insert(cat);
            let exp = &ex["expected"];
            let complete = exp["outcome"] == "complete";
            check((cat!="positive"||complete)&&(cat!="negative"||!complete),"examples.category")?;
            let input:Input=decode(json!({"raw":ex["raw"],"source":ex["source"],"scope":ex["scope"],"observation_id":ex["observation_id"]}))?;
            let parsed=if self.a.parser_components.is_some(){Some(parser_preview_all(&self.a.parsers,self.a.parser_components.as_deref().unwrap_or(&[]),&input)?)}else{None};
            let graph=parsed.as_ref().is_some_and(|r|r["outcome"]=="unique_match"&&self.a.parsers.iter().any(|p|p.codec==Codec::ComponentGraph&&json!(p.r)==r["parser"]));
            let mut keys=vec!["outcome","diagnostics"];
            if complete{keys.extend(["core","modules"]);if graph||exp.get("lineage").is_some(){keys.push("lineage");}}
            if graph{keys.push("parser_captures");}
            check(shape(exp,&keys),"examples.expected")?;
            let r = self.evaluate(&input)?;
            let mut actual = json!({"outcome":r["outcome"],"diagnostics":r["diagnostics"]});
            if graph {actual["parser_captures"]=parsed.as_ref().unwrap()["captures"].clone();}
            if r["outcome"] == "complete" {
                actual["core"] = r["event"]["core"].clone();
                actual["modules"] = r["event"]["modules"].clone();
                if r["event"]["schema_version"]==MODULE_OUTPUT_SCHEMA||r["event"]["schema_version"]==CHAIN_OUTPUT_SCHEMA||graph{actual["lineage"]=semantic_lineage(&r["event"])?;}
                if r["event"]["schema_version"]==MODULE_OUTPUT_SCHEMA || r["event"]["schema_version"]==CHAIN_OUTPUT_SCHEMA {
                    if actual==*exp {
                        let tax=r["event"]["taxonomy"]["id"].as_str().unwrap();
                        for m in r["event"]["modules"].as_array().unwrap() {
                            if m.get("definition_ref").is_none(){continue;}
                            let id=m["id"].as_str().unwrap();
                            module_coverage.get_mut(&(tax.to_owned(),id.to_owned())).ok_or("examples.module_coverage")?.insert(cat);
                        }
                    }
                }
            }
            checks.push(json!({"id":id,"category":cat,"expected":exp,"actual":actual,"passed":actual==*exp}));
        }
        Ok(
            json!({"format":"ares.ir.gate/1.0.0","bundle_id":self.m.bundle_id,"artifact_digest":self.m.artifact_digest,"examples_digest":self.m.examples_digest,"runtime_version":VERSION,"passed":categories.len()==3&&checks.iter().all(|c|c["passed"]==true)&&module_coverage.values().all(|c|c.contains("positive")&&c.contains("boundary")),"checks":checks}),
        )
    }
}
// The view borrows a loaded bundle; it cannot outlive or modify that bundle.
struct PreparedBundle<'a>{bundle:&'a Bundle,parsers:PreparedParsers<'a>}
impl<'a> PreparedBundle<'a>{
    fn new(bundle:&'a Bundle)->Res<Self>{
        Ok(Self{bundle,parsers:PreparedParsers::new(&bundle.a.parsers,bundle.a.parser_components.as_deref().unwrap_or(&[]))?})
    }
    fn evaluate(&self,x:&Input)->Res<V>{self.bundle.evaluate_match(x,self.parsers.parse(x)?)}
}
struct Preview{parsers:Vec<Parser>,components:Vec<V>}
fn load_preview_all(v:V)->Res<Preview>{
    let graph=v["parser_extension"]==parser_graph::EXTENSION;
    let mut keys=vec!["format","parser_extension","rules_digest","artifact_digest","parsers"];
    if graph{keys.extend(["parser_components","parser_graph_dispatch"]);}
    check(shape(&v,&keys),"preview.shape")?;
    check(v["format"]==PARSER_PREVIEW && serde_json_canonicalizer::to_vec(&v).map_err(|_|"preview.shape")?.len()<=256*1024,"preview.version_or_resource")?;
    let ps:Vec<Parser>=decode(v["parsers"].clone())?;
    let components:Vec<V>=if graph{decode(v["parser_components"].clone())?}else{vec![]};
    check(size(ps.len()) && unique(ps.iter().map(|p|p.r.id.as_str()).chain(components.iter().filter_map(|x|x["ref"]["id"].as_str()))),"preview.rules")?;
    let art=if graph{json!({"parsers":v["parsers"],"parser_components":components,"parser_graph_dispatch":v["parser_graph_dispatch"]})}else{v["parsers"].clone()};
    check(v["parser_extension"]==parser_extension(&ps) && v["artifact_digest"]==digest(&art),"preview.digest_or_extension")?;
    let mut source=v["parsers"].clone();
    for (row,p) in source.as_array_mut().unwrap().iter_mut().zip(&ps) {
        let r=row.as_object_mut().ok_or("preview.rule")?;check_template_presence(r)?;check(p.r.valid(),"rule.ref")?;
        r.remove("ref").ok_or("rule.ref")?;
        r.insert("format".into(),json!(if p.codec==Codec::ComponentGraph{parser_graph::FORMAT}else{"ares.parser/1.0.0"}));
        r.insert("id".into(),json!(p.r.id));r.insert("version".into(),json!(p.r.version));
        check(digest(&json!(r))==p.r.digest,"rule.digest")?;validate_parser(p)?;
    }
    if graph{
        let mut defs=components.clone();
        for d in &mut defs{let o=d.as_object_mut().ok_or("rule.ref")?;let r:Ref=decode(o.remove("ref").ok_or("rule.ref")?)?;
            check(r.valid(),"rule.ref")?;o.insert("format".into(),json!(parser_graph::COMPONENT_FORMAT));o.insert("id".into(),json!(r.id));o.insert("version".into(),json!(r.version));
            check(digest(&json!(o))==r.digest,"rule.digest")?;}
        check(v["parser_graph_dispatch"]==parser_graph::dispatch_plan(&ps,&components)?,"parser.graph.dispatch")?;
        source=json!({"parsers":source,"parser_components":defs});
    }
    check(v["rules_digest"]==digest(&source)&&serde_json_canonicalizer::to_vec(&source).map_err(|_|"preview.shape")?.len()<=128*1024,"preview.rules_digest_or_resource")?;
    Ok(Preview{parsers:ps,components})
}
#[cfg(test)]
fn load_preview(v:V)->Res<Vec<Parser>>{
    let p=load_preview_all(v)?;check(parser_extension(&p.parsers)!=parser_graph::EXTENSION,"preview.legacy")?;Ok(p.parsers)
}
fn run() -> Res<V> {
    validate_normalization_catalog()?;
    let args: Vec<_> = std::env::args().collect();
    check((3..=4).contains(&args.len()), "cli.usage")?;
    if args[1]=="taxonomy-preview" {
        let artifact=file(&args[2])?;
        let rows=if args.len()==4 {file(&args[3])?} else {read(io::stdin().lock())?};
        return taxonomy_preview::evaluate(artifact,rows);
    }
    if args[1]=="normalize-preview" {
        let artifact=file(&args[2])?;
        let rows=if args.len()==4 {file(&args[3])?} else {read(io::stdin().lock())?};
        return normalization_preview::evaluate(artifact,rows);
    }
    if args[1]=="parse-preview"||args[1]=="inspect-graph" {
        let preview=load_preview_all(file(&args[2])?)?;
        let rows=if args.len()==4 {file(&args[3])?} else {read(io::stdin().lock())?};
        let inputs:Vec<Input>=decode(rows)?; check(inputs.len()<=256,"input.batch_limit")?;
        if args[1]=="inspect-graph"{
            check(preview.parsers.len()==1&&preview.parsers[0].codec==Codec::ComponentGraph,"preview.graph_single")?;
            let p=&preview.parsers[0];
            let graph=parser_graph::PreparedGraph::new(p,&preview.components)?;
            let mut out=Vec::new();let mut size=2usize;
            for x in &inputs{
                x.validate()?;check(x.source==p.source,"parser.source")?;
                let row=graph.run(&x.raw)?;
                let bytes=serde_json_canonicalizer::to_vec(&row).map_err(|_|"preview.response_resource")?.len();
                size=size.checked_add(bytes+usize::from(!out.is_empty())).ok_or("preview.response_resource")?;
                // Existing F01 wire bound, not an arbitrary operational cap.
                check(size as u64<=MAX_FILE,"preview.response_resource")?;out.push(row);
            }
            return Ok(V::Array(out));
        }
        let prepared=PreparedParsers::new(&preview.parsers,&preview.components)?;
        return Ok(V::Array(inputs.iter().map(|x|prepared.preview(x)).collect::<Res<_>>()?));
    }
    let b = Bundle::load(file(&args[2])?)?;
    match args[1].as_str() {
        "gate" if args.len() == 4 => b.gate(file(&args[3])?),
        "evaluate" => {
            let rows = if args.len() == 4 {
                file(&args[3])?
            } else {
                read(io::stdin().lock())?
            };
            let inputs: Vec<Input> = decode(rows)?;
            check(inputs.len() <= 256, "input.batch_limit")?;
            let prepared=PreparedBundle::new(&b)?;
            Ok(V::Array(
                inputs.iter().map(|x|prepared.evaluate(x)).collect::<Res<_>>()?,
            ))
        }
        _ => Err("cli.usage"),
    }
}
fn main() {
    // Keep cold commands and their established JSON/stdout contract unchanged.
    if std::env::args_os().nth(1).is_some_and(|a|a=="evaluate-stream") {
        if let Err(e)=evaluate_stream::cli() {
            eprintln!("{e}");
            std::process::exit(2);
        }
        return;
    }
    match run() {
        Ok(v) => println!("{}", v),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const GRAPH_BUNDLE:&str=include_str!("../../schemas/f07/fixtures/graph-bundle.json");
    const GRAPH_EXAMPLES:&str=include_str!("../../schemas/f05/fixtures/graph-examples.json");
    #[test]
    fn graph_native_frozen_controls_and_legacy_coexistence(){
        let v=fixture(GRAPH_BUNDLE);let b=Bundle::load(v).unwrap();let examples=fixture(GRAPH_EXAMPLES);
        let r=b.gate(examples.clone()).unwrap();assert_eq!(r["passed"],true,"{}",r);
        let ex=&examples.as_array().unwrap()[12];let result=b.evaluate(&input(ex)).unwrap();assert_eq!(result["outcome"],"complete");
        let p=b.a.parsers.iter().find(|p|p.codec==Codec::ComponentGraph).unwrap();
        let result=parser_graph::run(p,b.a.parser_components.as_deref().unwrap(),&input(ex).raw).unwrap();
        assert_eq!(result["outcome"],"unique_match");assert_eq!(result["captures"],ex["expected"]["parser_captures"]);
        assert!(result["trace"].is_array());assert_eq!(result["resource_usage"]["layers"],3);
    }
    #[test]
    fn prepared_bundle_matches_cold_frozen_controls_and_fresh_graph_meter(){
        let b=Bundle::load(fixture(GRAPH_BUNDLE)).unwrap();
        let components=b.a.parser_components.as_deref().unwrap();
        let prepared=PreparedBundle::new(&b).unwrap();
        let p=b.a.parsers.iter().find(|p|p.codec==Codec::ComponentGraph).unwrap();
        let graph=parser_graph::PreparedGraph::new(p,components).unwrap();
        let examples=fixture(GRAPH_EXAMPLES);
        let rows=examples.as_array().unwrap();
        for row in rows{
            let x=input(row);
            assert_eq!(b.evaluate(&x),prepared.evaluate(&x));
            assert_eq!(parser_preview_all(&b.a.parsers,components,&x),prepared.parsers.preview(&x));
            if x.source==p.source{assert_eq!(parser_graph::run(p,components,&x.raw),graph.run(&x.raw));}
        }
        // Deliberately fail between repeated successful observations: nothing
        // from the previous observation (including trace/usage) may survive.
        let good=input(&rows[12]);let first=graph.run(&good.raw).unwrap();
        let oversized="x".repeat(MAX_INPUT+1);
        let failure=graph.run(&oversized).unwrap();
        assert_eq!(failure["outcome"],"parser_error");
        assert_eq!(failure["diagnostics"],json!(["parser.resource"]));
        assert_eq!(failure,parser_graph::run(p,components,&oversized).unwrap());
        assert_eq!(graph.run(&good.raw).unwrap(),first);
        assert_eq!(graph.run_for(&b.a.parsers[0],&good.raw),Err("parser.graph.reference"));
        // Even a separately decoded parser with equal content is not the
        // same borrowed parser in this snapshot.
        let other=Bundle::load(fixture(GRAPH_BUNDLE)).unwrap();
        assert_eq!(graph.run_for(&other.a.parsers[1],&good.raw),Err("parser.graph.reference"));
        for (raw,source) in [("bad prefix".to_owned(),good.source.clone()),
                            (oversized,good.source.clone()),(good.raw.clone(),"foreign.source".to_owned())]{
            let mut x=input(&rows[12]);x.raw=raw;x.source=source;
            assert_eq!(b.evaluate(&x),prepared.evaluate(&x));
            assert_eq!(parser_preview_all(&b.a.parsers,components,&x),prepared.parsers.preview(&x));
        }
    }
    // Reconstruct source refs for intentionally varied, shape-valid synthetic
    // graph programs. Admission itself is not bypassed in the CLI paths.
    fn graph_test_source(b:&V)->V{
        let mut src=b["artifact"]["parsers"][1].clone();
        let old:Ref=decode(src.as_object_mut().unwrap().remove("ref").unwrap()).unwrap();
        src["id"]=json!(old.id);src["version"]=json!(old.version);src["format"]=json!(parser_graph::FORMAT);src
    }
    fn lower_test_parser(mut src:V)->Parser{
        let hash=digest(&src);let o=src.as_object_mut().unwrap();
        let id=o.remove("id").unwrap();let ver=o.remove("version").unwrap();o.remove("format");
        o.insert("ref".into(),json!({"id":id,"version":ver,"digest":hash}));
        let p:Parser=decode(src).unwrap();assert!(p.r.valid());validate_parser(&p).unwrap();p
    }
    #[test]
    fn prepared_graph_resource_failures_and_exact_diagnostic_trace(){
        let b=fixture(GRAPH_BUNDLE);let defs=b["artifact"]["parser_components"].as_array().unwrap();
        let examples=fixture(GRAPH_EXAMPLES);let good=input(&examples[12]);
        for (limit,reason) in [("max_work","parser.graph.resource.work"),("max_trace_rows","parser.graph.resource.trace_rows"),
                               ("max_trace_bytes","parser.graph.resource.trace_bytes"),("max_value_bytes","parser.graph.resource.value_bytes")]{
            let mut src=graph_test_source(&b);src["execution_limits"][limit]=json!(1);
            let ps=[lower_test_parser(src)];let p=&ps[0];
            let graph=parser_graph::PreparedGraph::new(p,defs).unwrap();
            let warm=PreparedParsers::new(&ps,defs).unwrap();
            let cold=parser_graph::run(p,defs,&good.raw).unwrap();
            assert_eq!(cold["outcome"],"parser_error", "{limit}: {cold}");
            assert_eq!(cold["diagnostics"],json!([reason]), "{limit}: {cold}");
            assert_eq!(graph.run(&good.raw).unwrap(),cold);
            assert_eq!(graph.run("bad prefix").unwrap(),parser_graph::run(p,defs,"bad prefix").unwrap());
            assert_eq!(graph.run(&good.raw).unwrap(),cold);
            assert_eq!(warm.preview(&good),parser_preview_all(&ps,defs,&good));
        }
        let mut src=graph_test_source(&b);src["max_bytes"]=json!(3);
        let ps=[lower_test_parser(src)];let warm=PreparedParsers::new(&ps,defs).unwrap();
        let cold=parser_preview_all(&ps,defs,&good).unwrap();
        assert_eq!(cold["diagnostics"],json!(["parser.resource"]));
        assert_eq!(warm.preview(&good).unwrap(),cold);
    }
    #[test]
    fn prepared_graph_preserves_both_match_order_and_internal_choice_ambiguity(){
        let b=fixture(GRAPH_BUNDLE);let defs=b["artifact"]["parser_components"].as_array().unwrap();
        let examples=fixture(GRAPH_EXAMPLES);let good=input(&examples[12]);
        let src=graph_test_source(&b);let mut another=src.clone();another["id"]=json!("graph.document.another");
        let mut ps=vec![lower_test_parser(src.clone()),lower_test_parser(another)];
        let mut result=None;
        for _ in 0..2{
            let warm=PreparedParsers::new(&ps,defs).unwrap();
            let cold=parser_preview_all(&ps,defs,&good).unwrap();
            assert_eq!(cold["outcome"],"ambiguous_parser");
            assert_eq!(cold["matched_parsers"].as_array().unwrap().len(),2);
            assert_eq!(cold["matched_parsers"][0]["id"],"graph.document");
            assert_eq!(cold["diagnostics"],json!(["parser.multiple"]));
            assert_eq!(warm.preview(&good).unwrap(),cold);
            if let Some(ref earlier)=result{assert_eq!(&cold,earlier);}result=Some(cold);
            drop(warm);ps.reverse();
        }
        // Make one exact component choice with two distinct branches pointing
        // at the same matching existing frame; neither branch is pruned.
        let mut src=src;
        let frame_ref=src["graph"]["layers"][0]["operation"]["component_ref"].clone();
        let mut choice=json!({"format":parser_graph::COMPONENT_FORMAT,"id":"choice-test","version":"1.0.0",
            "description":"Synthetic ambiguity control","kind":"composite","expression":{"kind":"choice","alternatives":[
                {"id":"first","component_ref":frame_ref},{"id":"second","component_ref":frame_ref}]}});
        let hash=digest(&choice);let o=choice.as_object_mut().unwrap();o.remove("id");o.remove("version");o.remove("format");
        let choice_ref=json!({"id":"choice-test","version":"1.0.0","digest":hash});
        o.insert("ref".into(),choice_ref.clone());
        let mut defs=defs.clone();defs.push(choice);
        src["graph"]["layers"][0]["operation"]["component_ref"]=choice_ref;
        let ps=[lower_test_parser(src)];let graph=parser_graph::PreparedGraph::new(&ps[0],&defs).unwrap();
        let cold=parser_graph::run(&ps[0],&defs,&good.raw).unwrap();
        assert_eq!(cold["outcome"],"parser_error");
        assert_eq!(cold["diagnostics"],json!(["parser.graph.component_ambiguous"]));
        assert!(cold["trace"].as_array().unwrap().iter().any(|r|r["status"]=="ambiguous"));
        assert_eq!(graph.run(&good.raw).unwrap(),cold);
        let warm=PreparedParsers::new(&ps,&defs).unwrap();
        assert_eq!(warm.preview(&good),parser_preview_all(&ps,&defs,&good));
    }
    #[test]
    fn prepared_mixed_source_checks_all_candidates_before_returning_a_match(){
        let b=fixture(GRAPH_BUNDLE);let defs=b["artifact"]["parser_components"].as_array().unwrap();
        let mut src=graph_test_source(&b);src["execution_limits"]["max_work"]=json!(1);
        let literal=json!({"format":"ares.parser/1.0.0","id":"legacy.good","version":"1.0.0",
            "source":src["source"],"capture_schema":"1.0.0","codec":"literal-template","max_bytes":4096,
            "discriminators":{},"captures":[{"name":"value","key":"value","required":true}],
            "template":{"parts":[{"literal":"X|","key":"value","mode":"token","words":1}],"suffix":";"}});
        let mut ps=vec![lower_test_parser(literal),lower_test_parser(src)];
        let mut x=input(&fixture(GRAPH_EXAMPLES)[12]);x.raw="X|value;".into();
        for _ in 0..2{
            let warm=PreparedParsers::new(&ps,defs).unwrap();
            let cold=parser_preview_all(&ps,defs,&x).unwrap();
            assert_eq!(cold["outcome"],"parser_error");
            assert_eq!(cold["diagnostics"],json!(["parser.graph.resource.work"]));
            assert_eq!(cold["matched_parsers"].as_array().unwrap().len(),1);
            assert_eq!(cold["matched_parsers"][0]["id"],"legacy.good");
            assert_eq!(warm.preview(&x).unwrap(),cold);
            drop(warm);ps.reverse();
        }
        // Same immutable preparation must preserve the existing all-JSON
        // decode diagnostic and the other legacy codec outcomes verbatim.
        for (bundle,examples) in [(KV,KEX),(JSON,JEX),(TEMPLATE_BUNDLE,TEMPLATE_EXAMPLES),
            (include_str!("../../schemas/f07/fixtures/multimodule-bundle.json"),include_str!("../../schemas/f05/fixtures/multimodule-examples.json"))]{
            let b=Bundle::load(fixture(bundle)).unwrap();let prepared=PreparedBundle::new(&b).unwrap();
            let defs=b.a.parser_components.as_deref().unwrap_or(&[]);
            for row in fixture(examples).as_array().unwrap(){
                let x=input(row);assert_eq!(prepared.evaluate(&x),b.evaluate(&x));
                assert_eq!(prepared.parsers.preview(&x),parser_preview_all(&b.a.parsers,defs,&x));
            }
        }
    }
    #[test]
    fn graph_native_rehashed_dispatch_and_component_tamper_refused(){
        let mut v=fixture(GRAPH_BUNDLE);v["artifact"]["parser_graph_dispatch"]["synthetic.graph"]["max_work"]=json!(1);
        seal_artifact(&mut v);assert!(Bundle::load(v).is_err());
        let mut v=fixture(GRAPH_BUNDLE);v["artifact"]["parser_components"][0]["description"]=json!("altered");
        seal_artifact(&mut v);assert!(Bundle::load(v).is_err());
    }
    const KV: &str = include_str!("../../schemas/f07/fixtures/baseline-bundle.json");
    const JSON: &str = include_str!("../../schemas/f07/fixtures/json-bundle.json");
    const KEX: &str = include_str!("../../schemas/f05/fixtures/baseline-examples.json");
    const JEX: &str = include_str!("../../schemas/f05/fixtures/json-examples.json");
    fn fixture(s: &str) -> V {
        strict(s.as_bytes()).unwrap()
    }
    fn seal_manifest(v: &mut V) {
        let mut m = v["manifest"].clone();
        m.as_object_mut().unwrap().remove("bundle_id");
        v["manifest"]["bundle_id"] = json!(digest(&m));
    }
    fn seal_artifact(v: &mut V) {
        v["manifest"]["artifact_digest"] = json!(digest(&v["artifact"]));
        seal_manifest(v);
    }
    fn input(x: &V) -> Input {
        decode(json!({"raw":x["raw"],"source":x["source"],"scope":x["scope"],"observation_id":x["observation_id"]})).unwrap()
    }
    const TEMPLATE_BUNDLE: &str = include_str!("../../schemas/f07/fixtures/template-bundle.json");
    const TEMPLATE_EXAMPLES: &str = include_str!("../../schemas/f05/fixtures/template-examples.json");
    const TEMPLATE_RULES: &str = include_str!("../../schemas/f05/fixtures/template-rules.json");
    fn preview_from_rules(rules: &V) -> V {
        let source=&rules["parsers"];
        let mut artifact=source.clone();
        for r in artifact.as_array_mut().unwrap() {
            let d=digest(r);
            let o=r.as_object_mut().unwrap();
            let id=o.remove("id").unwrap(); let version=o.remove("version").unwrap(); o.remove("format");
            o.insert("ref".into(),json!({"id":id,"version":version,"digest":d}));
        }
        json!({"format":PARSER_PREVIEW,"parser_extension":TEMPLATE_EXTENSION,"rules_digest":digest(source),"artifact_digest":digest(&artifact),"parsers":artifact})
    }
    #[test]
    fn literal_template_independent_preview_and_full_gate() {
        let examples=fixture(TEMPLATE_EXAMPLES);
        let rows=examples.as_array().unwrap();
        let raw_rules=fixture(TEMPLATE_RULES);
        let ps=load_preview(preview_from_rules(&raw_rules)).unwrap();
        let first=parser_preview(&ps,&input(&rows[0])).unwrap();
        assert_eq!(first["outcome"],"unique_match");
        assert_eq!(first["captures"]["time"],json!({"state":"present","path":"template:time","value":"Mar  4 2024 05:06:07"}));
        assert_eq!(first["captures"]["src_ip"]["value"],"192.0.2.1");
        assert_eq!(first["captures"]["src_port"]["value"],"120");
        assert_eq!(first["captures"]["tag"]["value"],"0xAbC");
        for i in [2,3,4] {
            let r=parser_preview(&ps,&input(&rows[i])).unwrap();
            assert_eq!(r["outcome"],"unknown_format"); assert_eq!(r["captures"],V::Null);
        }
        let b=Bundle::load(fixture(TEMPLATE_BUNDLE)).unwrap();
        assert_eq!(b.m.extensions,json!({"parser":"1.1.0","normalization":"1.1.0","taxonomy":"1.0.0"}));
        let gate=b.gate(examples.clone()).unwrap(); assert_eq!(gate["passed"],true,"{gate}");
        for r in rows {
            let actual=b.evaluate(&input(r)).unwrap();
            assert_eq!(actual["outcome"],r["expected"]["outcome"]);
            if actual["outcome"]=="complete" {
                assert_eq!(actual["event"]["core"],r["expected"]["core"]);
                assert_eq!(actual["event"]["modules"],r["expected"]["modules"]);
                assert_eq!(actual["event"]["lineage"]["core.event_time"]["path"],"template:time");
            }
        }
    }
    #[test]
    fn literal_template_rejects_rehashed_malformed_shape_and_second_match() {
        let r=fixture(TEMPLATE_RULES); let ex=fixture(TEMPLATE_EXAMPLES);
        let mut ambiguous=r.clone(); let mut second=r["parsers"][0].clone(); second["id"]=json!("synthetic.net.parser.second");
        ambiguous["parsers"].as_array_mut().unwrap().push(second);
        let ps=load_preview(preview_from_rules(&ambiguous)).unwrap();
        let out=parser_preview(&ps,&input(&ex[0])).unwrap(); assert_eq!(out["outcome"],"ambiguous_parser"); assert_eq!(out["captures"],V::Null);
        for kind in ["mode","literal","words","optional","unicode"] {
            let mut bad=r.clone(); let p=&mut bad["parsers"][0];
            match kind {
                "mode"=>p["template"]["parts"][0]["mode"]=json!("regex"),
                "literal"=>p["template"]["parts"][2]["literal"]=json!(""),
                "words"=>p["template"]["parts"][2]["literal"]=json!(":"),
                "optional"=>p["captures"][0]["required"]=json!(false),
                _=>p["template"]["suffix"]=json!("λ"),
            }
            assert!(load_preview(preview_from_rules(&bad)).is_err(),"{kind}");
        }
        // A launcher cannot claim old runtime compatibility by relabeling/resealing a new extension.
        let mut b=fixture(TEMPLATE_BUNDLE); b["manifest"]["extensions"]["parser"]=json!(VERSION); seal_manifest(&mut b);
        assert!(Bundle::load(b).is_err());
        let valid=load_preview(preview_from_rules(&r)).unwrap();
        let mut x=input(&ex[0]); x.raw.push('\n'); assert_eq!(parser_preview(&valid,&x).unwrap()["outcome"],"unknown_format");
        let mut x=input(&ex[0]); x.raw=x.raw.replace("0xAbC","0x"); assert_eq!(parser_preview(&valid,&x).unwrap()["outcome"],"unknown_format");
        let mut x=input(&ex[0]); x.raw="a".repeat(MAX_INPUT+1); assert_eq!(parser_preview(&valid,&x).unwrap()["outcome"],"parser_error");
    }
    const MULTI_BUNDLE:&str=include_str!("../../schemas/f07/fixtures/multimodule-bundle.json");
    const MULTI_EXAMPLES:&str=include_str!("../../schemas/f05/fixtures/multimodule-examples.json");
    #[test]
    fn independent_module_definitions_mixed_legacy_and_new_gate() {
        let bundle=Bundle::load(fixture(MULTI_BUNDLE)).unwrap();
        assert_eq!(bundle.m.output_schema,MODULE_OUTPUT_SCHEMA);
        assert_eq!(bundle.m.extensions["taxonomy"],TAXONOMY_EXTENSION);
        assert_eq!(bundle.a.module_definitions.as_ref().unwrap().len(),3);
        let examples=fixture(MULTI_EXAMPLES);
        let gate=bundle.gate(examples.clone()).unwrap(); assert_eq!(gate["passed"],true,"{gate}");
        let mut first=V::Null;let mut second=V::Null;
        for ex in examples.as_array().unwrap() {
            let event=bundle.evaluate(&input(ex)).unwrap();
            if ex["id"]=="document-read" {
                assert_eq!(event["event"]["schema_version"],VERSION);
                assert_eq!(event["event"]["modules"],ex["expected"]["modules"]);
                assert!(event["event"]["lineage"].get("module.size").is_some());
            }
            if ex["id"]=="mm-a-1" {first=event.clone();}
            if ex["id"]=="mm-b-1" {second=event.clone();}
            if ex["id"]=="mm-a-4" {assert_eq!(event["outcome"],"complete");assert_eq!(event["event"]["modules"].as_array().unwrap().len(),2);}
            if ex["id"]=="mm-a-8" {assert_eq!(event["outcome"],"taxonomy_error");assert!(event["diagnostics"].as_array().unwrap().contains(&json!("taxonomy.module_applicability_unknown")));}
        }
        for r in [&first,&second] {
            let event=&r["event"];
            assert_eq!(event["schema_version"],MODULE_OUTPUT_SCHEMA);
            assert_ne!(event["modules"][0]["fields"]["value"],event["modules"][1]["fields"]["value"]);
            assert_eq!(event["lineage"]["module/audit.actor/value"]["module_definition"],event["modules"][0]["definition_ref"]);
            assert_eq!(event["lineage"]["module/audit.object/value"]["module_definition"],event["modules"][1]["definition_ref"]);
        }
        assert_eq!(first["event"]["modules"][0]["definition_ref"],second["event"]["modules"][0]["definition_ref"]);
        assert_ne!(first["event"]["normalization"],second["event"]["normalization"]);
        assert_ne!(module_path("a.b","c"),module_path("a","b.c"));
    }
    #[test]
    fn multi_module_semantics_and_heldout_tamper_fails_closed() {
        assert!(typed_module_value("integer",&json!(1)));assert!(!typed_module_value("integer",&json!(true)));
        let valid=fixture(MULTI_BUNDLE);
        let mut forged=valid.clone();forged["artifact"]["module_definitions"][0]["description"]=json!("forged");seal_artifact(&mut forged);
        assert!(Bundle::load(forged).is_err());
        let mut def=valid["artifact"]["module_definitions"][0].clone();
        def["slots"][1]["type"]=json!("integer");def["applicability"]["all_of"][0]["value"]=json!(true);
        let bad:ModuleDefinition=decode(def).unwrap();assert_eq!(validate_module_definition(&bad),Err("module.predicate_type"));
        let mut examples=fixture(MULTI_EXAMPLES);
        let row=examples.as_array_mut().unwrap().iter_mut().find(|e|e["id"]=="mm-a-1").unwrap();
        row["expected"]["lineage"]["module/audit.actor/value"]["capture"]=json!("resource");
        let mut altered=valid.clone();altered["manifest"]["examples_digest"]=json!(digest(&examples));seal_manifest(&mut altered);
        assert_eq!(Bundle::load(altered).unwrap().gate(examples).unwrap()["passed"],false);
        let mut examples=fixture(MULTI_EXAMPLES);examples.as_array_mut().unwrap().retain(|e|e["id"]!="mm-a-2");
        let mut altered=valid;altered["manifest"]["examples_digest"]=json!(digest(&examples));seal_manifest(&mut altered);
        assert_eq!(Bundle::load(altered).unwrap().gate(examples).unwrap()["passed"],false);
    }
    #[test]
    fn f01_canonical_vectors() {
        let v = fixture(include_str!(
            "../../schemas/f01/fixtures/contract-vectors.json"
        ));
        for x in v["canonical_vectors"].as_array().unwrap() {
            assert_eq!(
                hex(&serde_json_canonicalizer::to_vec(&x["value"]).unwrap()),
                x["expected_utf8_hex"].as_str().unwrap()
            );
            assert_eq!(digest(&x["value"]), x["sha256"].as_str().unwrap());
        }
    }
    #[test]
    fn frozen_f05_suites() {
        for (b, e, n) in [(KV, KEX, 12), (JSON, JEX, 14)] {
            let b = Bundle::load(fixture(b)).unwrap();
            let ex = fixture(e);
            let gate = b.gate(ex.clone()).unwrap();
            assert_eq!(gate["passed"], true, "{gate}");
            assert_eq!(gate["checks"].as_array().unwrap().len(), n);
            for x in ex.as_array().unwrap() {
                let actual = b.evaluate(&input(x)).unwrap();
                assert_eq!(actual["outcome"], x["expected"]["outcome"]);
                if actual["outcome"] == "complete" {
                    let ev = &actual["event"];
                    assert_eq!(ev["bundle_id"], b.m.bundle_id);
                    assert_eq!(ev["rules_digest"], b.m.rules_digest);
                    assert_eq!(ev["scope"], x["scope"]);
                    assert_eq!(ev["source"], x["source"]);
                    assert_eq!(ev["observation_id"], x["observation_id"]);
                    assert_eq!(ev["schema_version"], "1.0.0");
                    assert_eq!(ev["lineage"].as_object().unwrap().len(), 6);
                    for l in ev["lineage"].as_object().unwrap().values() {
                        assert_eq!(l["parser"], ev["parser"]);
                        assert_eq!(l["normalization"], ev["normalization"]);
                        assert_eq!(l["taxonomy"], ev["taxonomy"]);
                    }
                } else {
                    assert_eq!(actual["event"], V::Null);
                }
            }
        }
    }
    #[test]
    fn invalid_bundle_and_gate() {
        let original = fixture(KV);
        let mut altered = original.clone();
        altered["artifact"]["parsers"][0]["max_bytes"] = json!(1);
        assert!(Bundle::load(altered).is_err());
        let mut altered = original.clone();
        altered["artifact"]["normalizers"][0]["fields"][0]["operation"] = json!("exec");
        seal_artifact(&mut altered);
        assert!(Bundle::load(altered).is_err());
        let mut altered = original.clone();
        altered["manifest"]["runtime_version"] = json!("2.0.0");
        seal_manifest(&mut altered);
        assert!(Bundle::load(altered).is_err());
        let mut altered = original.clone();
        altered["artifact"]["normalizers"][0]["fields"][0]["type"] = json!("string");
        seal_artifact(&mut altered);
        assert!(Bundle::load(altered).is_err());
        let mut altered = original.clone();
        altered["artifact"]["parsers"][0]["unknown"] = json!(true);
        seal_artifact(&mut altered);
        assert!(Bundle::load(altered).is_err());
        let mut ex = fixture(KEX);
        ex[0]["expected"]["core"]["subject"] = json!("not-expected");
        assert!(Bundle::load(original.clone())
            .unwrap()
            .gate(ex.clone())
            .is_err());
        let mut altered = original;
        altered["manifest"]["examples_digest"] = json!(digest(&ex));
        seal_manifest(&mut altered);
        assert_eq!(
            Bundle::load(altered).unwrap().gate(ex).unwrap()["passed"],
            false
        );
    }
    #[test]
    fn strict_json_profile() {
        for s in [
            r#"{"x":1,"x":2}"#,
            r#"{"x":1.0}"#,
            r#"{"x":-0.0}"#,
            r#"{"x":-0e0}"#,
            r#"{"x":-01}"#,
            r#"{"x":1-0}"#,
            r#"{"x":0.0}"#,
            r#"{"x":9007199254740992}"#,
            r#"{"x":"\uD800"}"#,
            r#"{"x":[{"y":1,"y":2}]}"#,
            r#"{} trailing"#,
        ] {
            assert!(strict(s.as_bytes()).is_err(), "{s}");
        }
    }
    #[test]
    fn lexical_negative_zero_is_integer_not_float() {
        assert_eq!(strict(b"-0").unwrap(), json!(0));
        assert_eq!(
            strict(br#"{"x":-0,"arr":[-0,-0],"s":"-0"}"#).unwrap(),
            json!({"x":0,"arr":[0,0],"s":"-0"})
        );
        let b = Bundle::load(fixture(JSON)).unwrap();
        let mut x = input(&fixture(JEX)[0]);
        x.raw = x.raw.replace("\"2048\"", "-0");
        let r = b.evaluate(&x).unwrap();
        assert_eq!(r["outcome"], "normalization_error");
        assert_eq!(r["diagnostics"], json!(["normalization.size_bytes.type"]));
    }
    #[test]
    fn all_candidates_and_bounds() {
        let mut b = Bundle::load(fixture(KV)).unwrap();
        // Test the evaluator's multi-match branch independent of gate admission. This
        // is a synthetic F05 overlap, not a comparison with another interpreter.
        let mut alt: Parser = decode(fixture(KV)["artifact"]["parsers"][0].clone()).unwrap();
        alt.r.id += ".another";
        b.a.parsers.push(alt);
        let x = input(&fixture(KEX)[0]);
        let r = b.evaluate(&x).unwrap();
        assert_eq!(r["outcome"], "ambiguous_parser");
        assert_eq!(r["matched_parsers"].as_array().unwrap().len(), 2);
        assert!(r["event"].is_null());
        b.a.parsers[1].max_bytes = 1;
        let r = b.evaluate(&x).unwrap();
        assert_eq!(r["outcome"], "parser_error");
        assert!(r["event"].is_null());
        let mut x = x;
        x.raw = "A".repeat(4097);
        assert_eq!(b.evaluate(&x).unwrap()["outcome"], "parser_error");
    }
    #[test]
    fn strict_timestamp_and_identity() {
        let b = Bundle::load(fixture(KV)).unwrap();
        let ex = fixture(KEX);
        let mut x = input(&ex[0]);
        for t in [
            "2026-02-30T00:00:00Z",
            "2026-03-10T10:15:60Z",
            "2026-03-10T10:15:00-00:00",
            "2026-03-10T10:15:00+00:60",
            "0001-01-01T00:00:00+01:00",
            "9999-12-31T23:59:59-01:00",
        ] {
            x.raw = format!("{t} user=demo-7 op=read object=doc-12 bytes=2048");
            let r = b.evaluate(&x).unwrap();
            assert_eq!(r["outcome"], "normalization_error", "{t}");
            assert!(r["event"].is_null());
        }
        x.observation_id = "bad".into();
        assert!(b.evaluate(&x).is_err());
    }
}
