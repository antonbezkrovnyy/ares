"""F05 local deterministic synthetic domain rules and validation."""
from .rules import DomainError, RuleSet, ref
from .pipeline import evaluate, parse, normalize, classify
from .examples import SOURCE, demo_record, demo_rules, demo_scope, demo_examples, baseline_record, baseline_rules, baseline_examples
from .validation import validate_rules, check_regression
from .adapter import DomainTools

__all__ = ["DomainError", "RuleSet", "DomainTools", "ref", "evaluate", "parse", "normalize", "classify", "SOURCE",
           "demo_record", "demo_rules", "demo_scope", "demo_examples", "baseline_record", "baseline_rules", "baseline_examples", "validate_rules", "check_regression"]
