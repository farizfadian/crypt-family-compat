"""Proof that the matrix can fail.

A green matrix means something only if the same harness, on the same
participants, turns red when the inputs are wrong. Three runs over a small
slice of the inputs:

1. control: nothing is sabotaged; it must have no FAIL, or the sabotage runs
   below prove nothing;
2. wrong password: every decryption gets a different password;
3. mismatched modes: every decryption uses another mode than the encryption.

Runs 2 and 3 must report no PASS at all, at least one FAIL, and a non-zero
exit code. Any other outcome means the harness cannot be trusted.
"""

from __future__ import annotations

from . import inputs, matrix
from .matrix import FAIL, PASS, SKIP


def run(participants, installed, missing, jobs, hide_paths, log=print, strict=False) -> tuple[int, str, list]:
    plaintexts = inputs.select(inputs.PLAINTEXTS, ["ascii", "non-ascii"])
    passwords = inputs.select(inputs.PASSWORDS, ["ascii"])
    problems: list[str] = []
    lines = ["## Self-test: can the matrix fail?", ""]
    lines.append(f"Inputs: plaintexts {', '.join(v.id for v in plaintexts)}; password {passwords[0].id}; all modes.")
    lines.append("")
    lines.append("| Run | PASS | FAIL | SKIP | EXPECTED-NO | Exit code | Verdict |")
    lines.append("|---|---|---|---|---|---|---|")
    results = []
    for sabotage in (None,) + matrix.SABOTAGES:
        label = sabotage or "control (no sabotage)"
        log(f"self-test run: {label}")
        result = matrix.run(participants, installed, missing, list(matrix.MODES), plaintexts, passwords, jobs,
                            sabotage=sabotage, hide_paths=hide_paths, log=log)
        results.append(result)
        code = result.exit_code(strict=False)
        verdict = "ok"
        if sabotage is None:
            if result.count(FAIL):
                verdict = "broken: the control run already fails, the sabotage runs prove nothing"
                problems.append(f"control: {result.count(FAIL)} FAIL cell(s) without sabotage")
        else:
            if result.count(PASS):
                verdict = "BROKEN: cells passed under sabotage"
                problems.append(f"{sabotage}: {result.count(PASS)} cell(s) reported PASS")
            if not result.count(FAIL):
                verdict = "BROKEN: nothing failed"
                problems.append(f"{sabotage}: no FAIL reported")
            if code == 0:
                problems.append(f"{sabotage}: the run would exit 0")
        if strict and result.count(SKIP):
            problems.append(f"{label}: {result.count(SKIP)} cell(s) skipped")
        lines.append(f"| {label} | {result.count(PASS)} | {result.count(FAIL)} | {result.count(SKIP)} | "
                     f"{result.count(matrix.EXPECTED_NO)} | {code} | {verdict} |")
    lines.append("")
    if problems:
        lines.append("**Self-test FAILED**: " + "; ".join(problems))
    else:
        lines.append("**Self-test passed**: the control run is clean and both sabotaged runs report FAIL and exit 1.")
    lines.append("")
    return (1 if problems else 0), "\n".join(lines) + "\n", results
