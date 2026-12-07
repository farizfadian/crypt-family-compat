"""Compare the deterministic part of a regenerated fixture with the committed one.

    python vectors/check_fixed.py <committed.json> <regenerated.json>

A fixture has random values (fresh salt and nonce on every run) and fixed ones
(an injected salt and nonce). The random ones cannot be compared; the password,
the fixed values and the list of cases can, and must be identical. Exits 1 on
any difference.
"""

from __future__ import annotations

import json
import sys


def shape(doc: dict) -> list:
    """The cases a fixture covers, without their random values."""
    cases = []
    for v in doc.get("vectors", []):
        cases.append({k: v[k] for k in v if k not in ("encrypted", "encoded")})
    return cases


def main(committed_path: str, regenerated_path: str) -> int:
    with open(committed_path, encoding="utf-8") as fh:
        committed = json.load(fh)
    with open(regenerated_path, encoding="utf-8") as fh:
        regenerated = json.load(fh)
    problems = []
    for key in ("password", "fixed"):
        if committed.get(key) != regenerated.get(key):
            problems.append(f"'{key}' differs")
    if shape(committed) != shape(regenerated):
        problems.append("the list of random-salt cases differs")
    if not committed.get("fixed"):
        problems.append("the committed fixture has no fixed values to compare")
    fixed = committed.get("fixed")
    count = sum(len(v) for v in fixed.values()) if isinstance(fixed, dict) else len(fixed or [])
    if problems:
        print(f"{committed_path}: " + "; ".join(problems))
        return 1
    print(f"{committed_path}: password, {count} fixed values and {len(shape(committed))} cases reproduced exactly")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2]))
