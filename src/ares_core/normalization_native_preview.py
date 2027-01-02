"""Owner-local, exact Rust normalization diagnostics; never a release gate alone."""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path

from .compiler import _lower_rule, compile_parser_preview
from .contracts import canonical_json, content_digest, validate_scope
from .domains import normalize
from .domains.rules import TYPES, parser_shape, normalization_shape, ref, require
from .downstream_checks import check_envelope, _normalized_view
from .normalization_chain import CHAIN_RULE_FORMAT, chain_scope

FORMAT = "ares.ir.normalization-preview/1.0.0"


def compile_normalization_preview(scope, parser, normalizer, *, parser_components=None):
    """No synthetic Taxonomy artifact is needed to validate a Normalizer."""
    validate_scope(scope)
    parser_shape(parser)
    normalization_shape(normalizer)
    require(normalizer["parser"] == ref(parser) and normalizer["capture_schema"] == parser["capture_schema"]
            and normalizer["id"] != parser["id"], "normalization.preview_binding")
    captures = {c["name"] for c in parser["captures"]}
    require(all(f["capture"] in captures for f in normalizer["fields"]), "normalization.preview_capture")
    if normalizer["format"] == CHAIN_RULE_FORMAT:
        require(chain_scope(normalizer) == scope, "normalization.preview_scope")
    lowered = _lower_rule(normalizer)
    for f in lowered["fields"]:
        f["type"] = TYPES[f["operation"]]
    artifact = {"format": FORMAT, "scope": deepcopy(scope),
                "parser_preview": compile_parser_preview([parser], parser_components=parser_components),
                "normalizer": lowered}
    artifact["artifact_digest"] = content_digest(artifact)
    require(len(canonical_json(artifact)) <= 256 * 1024, "normalization.preview_bounds")
    return artifact


class _View:
    def __init__(self, parser, normalizer):
        self.rules = {"parsers": [parser], "normalizers": [normalizer], "taxonomies": []}

    def to_dict(self):
        return self.rules


def native_normalization_stage(runtime, scope, parser, normalizer, upstream_ref, envelopes, *, parser_components=None):
    """Actual Rust and Python full typed stage parity; no fallback if Rust fails."""
    from .f07_pilot import RustRuntime
    require(type(runtime) is RustRuntime and 0 < len(envelopes) <= 256, "normalization.preview_runtime")
    artifact = compile_normalization_preview(scope, parser, normalizer, parser_components=parser_components)
    rows = []
    for env in envelopes:
        check_envelope("normalization", env, upstream_ref, parser, parser)
        require(env["scope"] == scope, "normalization.preview_scope")
        rows.append({"scope": scope, "source": parser["source"], "observation_id": env["observation_id"], "stage": env["stage"]})
    # Explicitly isolate the child; the binaries never get credentials.
    isolated = RustRuntime(Path(runtime.binary), isolated_environment=True)
    native = isolated._call("normalize-preview", artifact, rows)
    view = _View(parser, normalizer)
    reference = [normalize(view, env["stage"]) for env in envelopes]
    require(type(native) is list and canonical_json(native) == canonical_json(reference), "normalization.native_parity")
    return native, artifact["artifact_digest"]


def verify_native_controls(runtime, scope, parser, normalizer, upstream_ref, suite, *, parser_components=None):
    """Compare actual native output directly to frozen owner expectations."""
    rows, digest = native_normalization_stage(runtime, scope, parser, normalizer, upstream_ref,
                                               [case["upstream"] for case in suite], parser_components=parser_components)
    for row, case in zip(rows, suite):
        view = {k: row[k] for k in ("outcome", "diagnostics")}
        if row["outcome"] == "normalized":
            view["fields"] = _normalized_view(row, normalizer, parser)
        require(canonical_json(view) == canonical_json(case["expected"]), "normalization.native_controls")
    return {"passed": True, "checks": len(suite), "suite_digest": content_digest(suite),
            "artifact_digest": digest, "output_digest": content_digest(rows),
            "runtime_digest": sha256(Path(runtime.binary).read_bytes()).hexdigest()}
