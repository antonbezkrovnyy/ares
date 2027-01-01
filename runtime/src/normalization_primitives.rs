//! Metadata used by the native executor, from the same immutable packaged
//! contract as Python authoring/preview/compiler. No dynamic operation loading.
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::LazyLock};

const ERROR: &str = "normalization.primitive_manifest";
const SOURCE: &str = include_str!("../../src/ares_core/normalization_primitives.json");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    #[serde(rename = "type")]
    typ: String,
    unit: Option<String>,
    max_utf8_bytes: usize,
    missing: String,
    null: String,
    empty: String,
    wrong_type: String,
    implicit_cast: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Primitive {
    pub output_type: String,
    pub unit: Option<String>,
    pub ir_extension: String,
    pub parameters: String,
    pub maximum: Option<u64>,
    pub max_entries: Option<usize>,
    pub max_key_characters: Option<usize>,
    reasons: Vec<String>,
    contract: String,
    targets: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    format: String,
    input: Input,
    input_reasons: Vec<String>,
    operations: BTreeMap<String, Primitive>,
}

static CATALOG: LazyLock<Result<Catalog, &'static str>> = LazyLock::new(|| {
    serde_json::from_str(SOURCE).map_err(|_| ERROR)
});

fn catalog() -> Result<&'static Catalog, &'static str> {
    CATALOG.as_ref().map_err(|e| *e)
}

pub(crate) fn pin_digest() -> Result<String, &'static str> {
    let value: Value = serde_json::from_str(SOURCE).map_err(|_|ERROR)?;
    Ok(crate::digest(&value))
}

pub(crate) fn primitive(operation: &str) -> Result<&'static Primitive, &'static str> {
    catalog()?.operations.get(operation).ok_or(ERROR)
}

/// Exact native opcode inventory comes from the actual Rust enum. Every
/// packaged primitive must have an implementation; no extra/missing opcode is
/// accepted. Resource ceilings are checked against the wire representation.
pub(crate) fn validate(
    supported: &[&str], max_input: usize, max_int: u64, max_fields: usize,
) -> Result<(), &'static str> {
    let m = catalog()?;
    let i = &m.input;
    if m.format != "ares.normalization.primitives/1.0.0"
        || i.typ != "string" || i.unit.is_some() || i.max_utf8_bytes != max_input
        || i.missing != "reject" || i.null != "reject" || i.empty != "reject"
        || i.wrong_type != "reject" || i.implicit_cast
        || m.input_reasons.iter().map(String::as_str).collect::<Vec<_>>()
            != ["missing", "null", "empty", "type"]
        || m.operations.len() != supported.len()
        || !supported.iter().all(|name| m.operations.contains_key(*name))
    {
        return Err(ERROR);
    }
    for p in m.operations.values() {
        if !matches!(p.output_type.as_str(), "string" | "integer" | "timestamp")
            || !matches!(p.unit.as_deref(), None | Some("bytes"))
            || (p.unit.is_some() && p.output_type != "integer")
            || !matches!(p.ir_extension.as_str(), "1.0.0" | "1.1.0")
            || !matches!(p.parameters.as_str(), "none" | "exact-dictionary" | "fixed-utc-offset")
            || p.contract.is_empty()
            || !p.reasons.iter().all(|r| matches!(r.as_str(),
                 "invalid" | "range" | "unknown_enum" | "timestamp_context_or_format"))
            || p.targets.get("ares_native") != Some(&json!({"status":"implemented","extension":p.ir_extension}))
        {
            return Err(ERROR);
        }
        if (p.output_type == "integer") != p.maximum.is_some()
            || p.maximum.is_some_and(|n| n > max_int)
        {
            return Err(ERROR);
        }
        match p.parameters.as_str() {
            "exact-dictionary" => {
                if !p.max_entries.is_some_and(|n| n > 0 && n <= max_fields)
                    || !p.max_key_characters.is_some_and(|n| n > 0 && n <= max_input)
                {
                    return Err(ERROR);
                }
            }
            _ if p.max_entries.is_some() || p.max_key_characters.is_some() => return Err(ERROR),
            _ => (),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_shipped_contract_consumed() {
        crate::validate_normalization_catalog().unwrap();
        assert_eq!(primitive("uint-port").unwrap().maximum, Some(65535));
        assert_eq!(primitive("uint-bytes").unwrap().maximum, Some(crate::MAX_INT));
        assert_eq!(primitive("uint-bytes").unwrap().unit.as_deref(), Some("bytes"));
        assert_eq!(primitive("enum").unwrap().max_entries, Some(32));
        assert_eq!(primitive("syslog-year-timestamp").unwrap().parameters, "fixed-utc-offset");
        assert_eq!(primitive("nonempty-string").unwrap().ir_extension, "1.0.0");
        assert!(primitive("unregistered").is_err());
        assert!(validate(&["nonempty-string"], crate::MAX_INPUT, crate::MAX_INT, 32).is_err());
    }
}
