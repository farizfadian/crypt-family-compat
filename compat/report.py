"""Turning a MatrixResult into Markdown (job summary), JSON and a console summary."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import asdict

from .matrix import EXPECTED_NO, FAIL, PASS, SKIP, MatrixResult


def _grid_cell(cells) -> str:
    c = Counter(x.status for x in cells)
    parts = []
    if c[FAIL]:
        parts.append(f"**FAIL {c[FAIL]}**")
    if c[PASS]:
        parts.append(f"PASS {c[PASS]}")
    if c[EXPECTED_NO]:
        parts.append(f"no {c[EXPECTED_NO]}")
    if c[SKIP]:
        parts.append(f"SKIP {c[SKIP]}")
    return " · ".join(parts) or "-"


def _verdict(result: MatrixResult, strict: bool) -> str:
    code = result.exit_code(strict)
    if code == 0:
        return "PASS"
    if result.count(FAIL):
        return "FAIL"
    return "FAIL (strict: something was not run)"


def markdown(result: MatrixResult, strict: bool) -> str:
    env = result.environment
    names = {p["id"]: p["name"] for p in result.participants}
    ids = [p["id"] for p in result.participants]
    lines: list[str] = []
    title = "Crypt family compatibility matrix"
    if result.sabotage:
        title += f" (self-test: {result.sabotage})"
    lines.append(f"## {title}")
    lines.append("")
    lines.append(
        f"**{_verdict(result, strict)}** · {len(result.cells)} cells: "
        f"{result.count(PASS)} PASS, {result.count(FAIL)} FAIL, {result.count(SKIP)} SKIP, "
        f"{result.count(EXPECTED_NO)} EXPECTED-NO"
    )
    lines.append("")
    lines.append(
        f"Run {result.started} to {result.finished} (UTC) on `{env['platform']}` ({env['os']}), "
        f"locale `{env['locale']}`, Python {env['python']}. "
        f"Authoritative environment (Linux, UTF-8 locale): **{env['authoritative']}**."
    )
    lines.append("")
    lines.append(f"Inputs: plaintexts {', '.join(result.plaintexts)}; passwords {', '.join(result.passwords)}.")
    lines.append("")

    lines.append("### Participants")
    lines.append("")
    lines.append("| Participant | Version | Where it came from | Runtime | Arguments | Output | DES |")
    lines.append("|---|---|---|---|---|---|---|")
    for p in result.participants:
        name = p["name"] + (" (reference)" if p["reference"] else "")
        if not p["installed"]:
            lines.append(f"| {name} | - | **not installed**: {p['missing']} | - | - | - | - |")
            continue
        t = p["transport"]
        version = p["version"] or "?"
        if p["cli_version"]:
            version += f" (`{p['cli_version']}`)"
        lines.append(
            f"| {name} | {version} | {p['provenance']} | {p['runtime'] or '-'} | "
            f"{t.get('args', '-')} | {t.get('stdout', '-')} | {t.get('des', '-')} |"
        )
    notes = [(p["name"], n) for p in result.participants for n in p.get("notes", [])]
    for name, note in notes:
        lines.append(f"- {name}: {note}")
    lines.append("")

    for mode in result.modes:
        lines.append(f"### Mode `{mode}`")
        lines.append("")
        lines.append("Rows encrypt, columns decrypt. Each cell counts plaintexts × passwords.")
        lines.append("")
        lines.append("| encrypts \\ decrypts | " + " | ".join(names[i] for i in ids) + " |")
        lines.append("|---" * (len(ids) + 1) + "|")
        grid = defaultdict(list)
        for c in result.cells:
            if c.mode == mode:
                grid[(c.encryptor, c.decryptor)].append(c)
        for enc in ids:
            row = [_grid_cell(grid[(enc, dec)]) for dec in ids]
            lines.append(f"| **{names[enc]}** | " + " | ".join(row) + " |")
        lines.append("")

    fails = [c for c in result.cells if c.status == FAIL]
    if fails:
        lines.append(f"### FAIL ({len(fails)})")
        lines.append("")
        for c in fails[:200]:
            lines.append(
                f"- `{c.mode}` {names[c.encryptor]} → {names[c.decryptor]}, plaintext `{c.plaintext}`, "
                f"password `{c.password}`: {c.reason}"
            )
            if c.attribution:
                lines.append(f"  - attribution: {c.attribution}")
            if c.transport:
                lines.append(f"  - transport: {c.transport}")
            for key in ("encrypt", "decrypt"):
                for cmd in c.evidence.get(key, []):
                    lines.append(f"  - {key}: `{cmd}`")
            if "actual" in c.evidence:
                lines.append(f"  - expected `{c.evidence['plaintext']}`, got `{c.evidence['actual']}`")
        if len(fails) > 200:
            lines.append(f"- … {len(fails) - 200} more in the JSON report")
        lines.append("")

    skips = [c for c in result.cells if c.status == SKIP]
    if skips:
        lines.append(f"### SKIP ({len(skips)})")
        lines.append("")
        for reason, n in Counter(c.reason for c in skips).most_common():
            lines.append(f"- {n} × {reason}")
        lines.append("")

    nos = [c for c in result.cells if c.status == EXPECTED_NO]
    if nos:
        lines.append(f"### EXPECTED-NO ({len(nos)})")
        lines.append("")
        for reason, n in Counter(_short_reason(c.reason) for c in nos).most_common():
            lines.append(f"- {n} × {reason}")
        lines.append("")

    fallbacks = [c for c in result.cells if c.fallback and c.status == PASS]
    if fallbacks:
        by_pair = Counter(f"{names[c.encryptor]} → {names[c.decryptor]}" for c in fallbacks)
        lines.append(f"### Passed through env/file instead of arguments ({len(fallbacks)})")
        lines.append("")
        lines.append("These cells carry non-ASCII text that the command line of one side loses on this "
                     "platform (see the Arguments / Output columns). The wire format was still tested.")
        lines.append("")
        for pair, n in by_pair.most_common():
            lines.append(f"- {pair}: {n}")
        lines.append("")

    if result.strict_violations:
        lines.append("### Not fully run")
        lines.append("")
        for v in result.strict_violations:
            lines.append(f"- {v}")
        lines.append("")
    return "\n".join(lines) + "\n"


def _short_reason(reason: str) -> str:
    # "why (ran: detail)" -> "why (ran)": the details differ per cell.
    if " (ran: " in reason:
        return reason.split(" (ran: ")[0] + " (run, and confirmed)"
    return reason + " (nothing to run)"


def to_json(result: MatrixResult, strict: bool) -> str:
    doc = {
        "verdict": _verdict(result, strict),
        "strict": strict,
        "started": result.started,
        "finished": result.finished,
        "environment": result.environment,
        "sabotage": result.sabotage,
        "inputs": {"plaintexts": result.plaintexts, "passwords": result.passwords, "modes": result.modes},
        "counts": {s: result.count(s) for s in (PASS, FAIL, SKIP, EXPECTED_NO)},
        "strict_violations": result.strict_violations,
        "participants": result.participants,
        "cells": [asdict(c) for c in result.cells],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def console(result: MatrixResult, strict: bool) -> str:
    names = {p["id"]: p["name"] for p in result.participants}
    out = [
        f"{_verdict(result, strict)}: {len(result.cells)} cells, {result.count(PASS)} PASS, "
        f"{result.count(FAIL)} FAIL, {result.count(SKIP)} SKIP, {result.count(EXPECTED_NO)} EXPECTED-NO"
        + (f" [sabotage: {result.sabotage}]" if result.sabotage else "")
    ]
    for p in result.participants:
        if p["installed"]:
            t = p["transport"]
            out.append(f"  {p['name']:<12} {p['version']:<8} {p['provenance']}  "
                       f"[args {t.get('args')}, output {t.get('stdout')}, DES {t.get('des')}]")
        else:
            out.append(f"  {p['name']:<12} NOT INSTALLED: {p['missing']}")
    fails = [c for c in result.cells if c.status == FAIL]
    for c in fails[:30]:
        out.append(f"  FAIL {c.mode} {names[c.encryptor]} -> {names[c.decryptor]} "
                   f"[{c.plaintext}/{c.password}]: {c.reason} | {c.attribution}")
    if len(fails) > 30:
        out.append(f"  ... {len(fails) - 30} more FAIL cells")
    for v in result.strict_violations:
        out.append(f"  not fully run: {v}")
    return "\n".join(out)
