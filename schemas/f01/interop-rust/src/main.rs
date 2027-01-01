// Only trusted synthetic fixtures. Not a production ingestion API, Parser, or
// Runtime; duplicate-key handling at Rust transport ingress is outside this test.
use serde_json::{Map, Value};
use serde_json_canonicalizer::to_vec;
use sha2::{Digest, Sha256};

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        write!(s, "{b:02x}").expect("writing to String");
        s
    })
}
fn hash(value: &Value) -> String {
    let canonical = to_vec(value).expect("valid JCS fixture value");
    hex(&Sha256::digest(&canonical))
}
fn pick(value: &Value, keys: &[&str]) -> Map<String, Value> {
    keys.iter().map(|&k| (k.to_owned(), value.get(k).expect("required test field").clone())).collect()
}
fn main() {
    let f: Value = serde_json::from_str(include_str!("../../fixtures/contract-vectors.json"))
        .expect("valid shared fixture");
    let vectors = f["canonical_vectors"].as_array().expect("vectors array");
    for row in vectors {
        let bytes = to_vec(&row["value"]).expect("valid fixture");
        assert_eq!(hex(&bytes), row["expected_utf8_hex"].as_str().unwrap(),
                   "wire mismatch on {}", row["name"]);
        assert_eq!(hex(&Sha256::digest(&bytes)), row["sha256"].as_str().unwrap(),
                   "SHA-256 mismatch on {}", row["name"]);
    }
    let e = &f["examples"]["research.create"];
    let p = &f["examples"]["Principal"];
    let mut projection = pick(e, &["scope", "message_type", "schema_version", "operation_id",
                                   "subject", "expected_revision", "payload"]);
    projection.insert("principal".into(),
                      Value::Object(pick(p, &["principal_id", "principal_kind", "effective_role"])));
    let ids = &f["identities"];
    assert_eq!(hash(e), ids["research_create_envelope"].as_str().unwrap());
    assert_eq!(hash(&Value::Object(projection)), ids["research_create_command"].as_str().unwrap());
    assert_eq!(hash(&f["examples"]["research.created"]), ids["research_created_envelope"].as_str().unwrap());
    println!("Verified {} JCS vectors and 3 identities.", vectors.len());
}
