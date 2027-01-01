"""Regenerate the structural schema with PYTHONPATH=src python schemas/f01/export.py.

The language-neutral witness vectors are intentionally pinned independently; this
command does not rewrite expected values when an implementation changes.
"""
import json
from pathlib import Path
from ares_core.contracts import schema_document


if __name__ == "__main__":
    path = Path(__file__).with_name("contracts.schema.json")
    path.write_text(json.dumps(schema_document(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
