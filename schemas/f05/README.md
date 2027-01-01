# F05 domain rule schemas

See [implementation and limitations](../../docs/implementation/F05_DOMAINS.md). The three distinct schema definitions are structural; use `RuleSet.from_dict` for semantic checks and exact dependency pins. The fixtures are newly authored synthetic audit cases and their **predeclared** expected projections. Regenerate with `PYTHONPATH=src python schemas/f05/export.py`. Do not replace expected results with observed outputs.
