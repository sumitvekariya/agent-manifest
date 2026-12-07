"""Export the reference SDK's manifest model as JSON Schema for the TypeScript verifier.

The TypeScript verifier validates a manifest against this export instead of a
hand-written copy of the model, so the two gates read one definition. Run from
the repository root with the reference SDK importable:

    python typescript/scripts/export_schema.py            # rewrite the file
    python typescript/scripts/export_schema.py --check    # fail if it is stale

CI runs the --check form, so a model change that is not re-exported fails there.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from agent_manifest.models import Manifest

TARGET = Path(__file__).resolve().parent.parent / "schema" / "manifest.schema.json"


def render() -> str:
    return json.dumps(Manifest.model_json_schema(), indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def main() -> int:
    text = render()
    if "--check" in sys.argv[1:]:
        if not TARGET.exists() or TARGET.read_text(encoding="utf-8") != text:
            print(f"{TARGET} is stale; run python typescript/scripts/export_schema.py", file=sys.stderr)
            return 1
        return 0
    TARGET.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
