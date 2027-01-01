use chrono::{DateTime, Datelike, Utc};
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
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    name: String,
    key: String,
    required: bool,
}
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
}
#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum Op {
    NonemptyString,
    UtcTimestamp,
    UintBytes,
    Enum,
}
impl Op {
    fn name(&self) -> &'static str {
        match self {
            Self::NonemptyString => "nonempty-string",
            Self::UtcTimestamp => "utc-timestamp",
            Self::UintBytes => "uint-bytes",
            Self::Enum => "enum",
        }
    }
    fn typ(&self) -> &'static str {
        match self {
            Self::UtcTimestamp => "timestamp",
            Self::UintBytes => "integer",
            _ => "string",
        }
    }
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
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Norm {
    #[serde(rename = "ref")]
    r: Ref,
    parser: Ref,
    capture_schema: String,
    fields: Vec<Field>,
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
struct Tax {
    #[serde(rename = "ref")]
    r: Ref,
    normalization: Ref,
    class_id: String,
    class_version: String,
    condition: Condition,
    core: Core,
    module: Module,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    parsers: Vec<Parser>,
    normalizers: Vec<Norm>,
    taxonomies: Vec<Tax>,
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
                    &m.output_schema,
                    &m.validator_version,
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
            m.limits == json!({"max_input_bytes":4096,"max_rules_per_domain":32,"max_fields":32})
                && m.extensions
                    == json!({"parser":VERSION,"normalization":VERSION,"taxonomy":VERSION}),
            "manifest.compatibility",
        )?;
        mv.as_object_mut().unwrap().remove("bundle_id");
        check(
            digest(&mv) == m.bundle_id && digest(&v["artifact"]) == m.artifact_digest,
            "bundle.digest",
        )?;
        let a: Artifact = decode(v["artifact"].clone())?;
        let mut rs = v["artifact"].clone();
        for (arr, domain) in [
            ("parsers", "parser"),
            ("normalizers", "normalization"),
            ("taxonomies", "taxonomy"),
        ] {
            for r in rs[arr].as_array_mut().unwrap() {
                let r = r.as_object_mut().unwrap();
                let rr: Ref = decode(r.remove("ref").ok_or("rule.ref")?)?;
                check(rr.valid(), "rule.ref")?;
                r.insert("format".into(), json!(format!("ares.{domain}/1.0.0")));
                r.insert("id".into(), json!(rr.id));
                r.insert("version".into(), json!(rr.version));
                if domain == "normalization" {
                    for f in r.get_mut("fields").unwrap().as_array_mut().unwrap() {
                        let f = f.as_object_mut().unwrap();
                        check(f.contains_key("unit"), "rule.unit")?;
                        f.remove("type");
                    }
                }
                if domain == "taxonomy" {
                    for f in r.get("module").unwrap()["fields"].as_array().unwrap() {
                        check(f.get("unit").is_some(), "rule.unit")?;
                    }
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
impl Artifact {
    fn validate(&self) -> Res<()> {
        let (ps, ns, ts) = (&self.parsers, &self.normalizers, &self.taxonomies);
        check(
            size(ps.len()) && size(ns.len()) && size(ts.len()),
            "rule.limit",
        )?;
        check(
            unique(
                ps.iter()
                    .map(|p| p.r.id.as_str())
                    .chain(ns.iter().map(|n| n.r.id.as_str()))
                    .chain(ts.iter().map(|t| t.r.id.as_str())),
            ),
            "rule.duplicate_id",
        )?;
        for p in ps {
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
            check(
                if p.codec == Codec::JsonObject {
                    !p.discriminators.is_empty()
                } else {
                    p.discriminators.is_empty() && p.captures[0].required
                },
                "parser.codec",
            )?;
        }
        check(
            unique(ns.iter().map(|n| n.parser.id.as_str())),
            "normalization.conflict",
        )?;
        for n in ns {
            let p = ps
                .iter()
                .find(|p| p.r == n.parser)
                .ok_or("dependency.parser")?;
            check(
                n.capture_schema == p.capture_schema
                    && size(n.fields.len())
                    && unique(n.fields.iter().map(|f| f.name.as_str())),
                "normalization.shape",
            )?;
            for f in &n.fields {
                check(
                    TOKEN.is_match(&f.name)
                        && p.captures.iter().any(|c| c.name == f.capture)
                        && f.typ == f.operation.typ(),
                    "normalization.field",
                )?;
                check(
                    f.unit.as_deref()
                        == if f.operation == Op::UintBytes {
                            Some("bytes")
                        } else {
                            None
                        },
                    "normalization.unit",
                )?;
                check(
                    if f.operation == Op::Enum {
                        size(f.mapping.len())
                            && f.mapping.iter().all(|(k, v)| {
                                !k.is_empty() && k.chars().count() <= 128 && TOKEN.is_match(v)
                            })
                    } else {
                        f.mapping.is_empty()
                    },
                    "normalization.mapping",
                )?;
            }
        }
        for t in ts {
            let n = ns
                .iter()
                .find(|n| n.r == t.normalization)
                .ok_or("dependency.normalization")?;
            check(
                TOKEN.is_match(&t.class_id)
                    && VER.is_match(&t.class_version)
                    && TOKEN.is_match(&t.module.id)
                    && VER.is_match(&t.module.version)
                    && size(t.module.fields.len())
                    && unique(t.module.fields.iter().map(|f| f.name.as_str())),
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
            for f in &t.module.fields {
                let nf = field(&f.field)?;
                check(
                    TOKEN.is_match(&f.name)
                        && matches!(f.typ.as_str(), "integer" | "string")
                        && f.typ == nf.typ
                        && f.unit == nf.unit,
                    "dependency.type",
                )?;
            }
        }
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
fn transform(v: &V, f: &Field) -> Result<V, &'static str> {
    if v.is_null() {
        return Err("null");
    }
    let s = v.as_str().ok_or("type")?;
    if s.is_empty() {
        return Err("empty");
    }
    match f.operation {
        Op::NonemptyString => Ok(v.clone()),
        Op::Enum => f.mapping.get(s).map(|x| json!(x)).ok_or("unknown_enum"),
        Op::UintBytes => {
            if !UINT.is_match(s) {
                return Err(if s.starts_with('-') {
                    "range"
                } else {
                    "invalid"
                });
            }
            let n = s.parse::<u64>().map_err(|_| "range")?;
            if n > MAX_INT {
                return Err("range");
            }
            Ok(json!(n))
        }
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
impl Bundle {
    fn evaluate(&self, x: &Input) -> Res<V> {
        x.validate()?;
        let ps: Vec<_> = self
            .a
            .parsers
            .iter()
            .filter(|p| p.source == x.source)
            .collect();
        if ps.is_empty() {
            return Ok(failure("unknown_format", &[], "parser.source"));
        }
        if x.raw.len() > MAX_INPUT {
            return Ok(failure("parser_error", &[], "parser.resource"));
        }
        let jr = strict(x.raw.as_bytes()).ok().and_then(|x| {
            x.as_object().map(|m| {
                m.iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect::<Obj>()
            })
        });
        let mut hits = vec![];
        let mut errors = vec![];
        for p in &ps {
            if x.raw.len() > p.max_bytes {
                errors.push("parser.resource".to_owned());
                continue;
            }
            let rec = match p.codec {
                Codec::JsonObject => jr.clone(),
                Codec::OrderedKv => ordered(&x.raw, p),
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
                    (
                        c.name.as_str(),
                        (
                            rec.get(&c.key).cloned(),
                            format!(
                                "{}{}",
                                if p.codec == Codec::JsonObject {
                                    "/"
                                } else {
                                    "token:"
                                },
                                c.key
                            ),
                        ),
                    )
                })
                .collect();
            hits.push((*p, caps));
        }
        let mut matched: Vec<_> = hits.iter().map(|(p, _)| p.r.clone()).collect();
        matched.sort_by(|a, b| (&a.id, &a.version).cmp(&(&b.id, &b.version)));
        if hits.len() > 1 {
            errors.insert(0, "parser.multiple".into());
            return Ok(result("ambiguous_parser", &matched, &errors, V::Null));
        }
        if !errors.is_empty() {
            return Ok(result("parser_error", &matched, &errors, V::Null));
        }
        if hits.is_empty() {
            return Ok(failure(
                "unknown_format",
                &matched,
                if ps.iter().all(|p| p.codec == Codec::JsonObject) && jr.is_none() {
                    "parser.decode"
                } else {
                    "parser.no_match"
                },
            ));
        }
        let (p, caps) = hits.pop().unwrap();
        let Some(n) = self.a.normalizers.iter().find(|n| n.parser == p.r) else {
            return Ok(failure(
                "normalization_error",
                &matched,
                "normalization.profile_missing",
            ));
        };
        let mut vals = BTreeMap::new();
        let mut line = BTreeMap::new();
        let mut diagnostics = vec![];
        let mut required_fail = false;
        for f in &n.fields {
            let (v, path) = &caps[f.capture.as_str()];
            match v.as_ref().ok_or("missing").and_then(|v| transform(v, f)) {
                Ok(v) => {
                    vals.insert(f.name.as_str(), v);
                    line.insert(f.name.as_str(),json!({"parser":p.r,"capture":f.capture,"path":path,"normalization":n.r,"operation":f.operation.name()}));
                }
                Err(reason) => {
                    diagnostics.push(format!("normalization.{}.{reason}", f.name));
                    required_fail |= f.required;
                }
            }
        }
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
                || t.module
                    .fields
                    .iter()
                    .any(|f| f.required && !vals.contains_key(f.field.as_str()))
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
        let mut modfields = Map::new();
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
        for f in &t.module.fields {
            if let Some(v) = vals.get(f.field.as_str()) {
                modfields.insert(f.name.clone(), v.clone());
                lineage.insert(format!("module.{}", f.name), l(&f.field));
            }
        }
        let event = json!({"scope":x.scope,"source":x.source,"observation_id":x.observation_id,"schema_version":self.m.output_schema,"rules_digest":self.m.rules_digest,"bundle_id":self.m.bundle_id,"parser":p.r,"capture_schema":p.capture_schema,"normalization":n.r,"taxonomy":t.r,"core":core,"class_version":t.class_version,"modules":[{"id":t.module.id,"version":t.module.version,"fields":modfields}],"lineage":lineage});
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
            check(
                if complete {
                    shape(exp, &["outcome", "diagnostics", "core", "modules"])
                } else {
                    shape(exp, &["outcome", "diagnostics"])
                },
                "examples.expected",
            )?;
            check(
                (cat != "positive" || complete) && (cat != "negative" || !complete),
                "examples.category",
            )?;
            let input: Input = decode(
                json!({"raw":ex["raw"],"source":ex["source"],"scope":ex["scope"],"observation_id":ex["observation_id"]}),
            )?;
            let r = self.evaluate(&input)?;
            let mut actual = json!({"outcome":r["outcome"],"diagnostics":r["diagnostics"]});
            if r["outcome"] == "complete" {
                actual["core"] = r["event"]["core"].clone();
                actual["modules"] = r["event"]["modules"].clone();
            }
            checks.push(json!({"id":id,"category":cat,"expected":exp,"actual":actual,"passed":actual==*exp}));
        }
        Ok(
            json!({"format":"ares.ir.gate/1.0.0","bundle_id":self.m.bundle_id,"artifact_digest":self.m.artifact_digest,"examples_digest":self.m.examples_digest,"runtime_version":VERSION,"passed":categories.len()==3&&checks.iter().all(|c|c["passed"]==true),"checks":checks}),
        )
    }
}
fn run() -> Res<V> {
    let args: Vec<_> = std::env::args().collect();
    check((3..=4).contains(&args.len()), "cli.usage")?;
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
            Ok(V::Array(
                inputs.iter().map(|x| b.evaluate(x)).collect::<Res<_>>()?,
            ))
        }
        _ => Err("cli.usage"),
    }
}
fn main() {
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
