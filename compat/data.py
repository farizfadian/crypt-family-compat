"""participants.json: who takes part, how to install them, how to call them."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

MODES: tuple[str, ...] = ("default", "jasypt", "jasypt-strong")
MODE_FLAGS: dict[str, list[str]] = {"default": [], "jasypt": ["--jasypt"], "jasypt-strong": ["--jasypt-strong"]}

# The wire format every family member writes. Two participants are expected to
# read each other in a mode exactly when they write the same format in it.
FAMILY = "family"

STYLES = ("family", "jasypt-cli")
SOURCE_KINDS = ("github-asset", "url", "npm", "pypi", "composer", "git", "command")


@dataclass(frozen=True)
class ModeSpec:
    """What a participant writes in one mode.

    ``format`` is ``"family"`` for the family's layout, another name for a
    different layout (the pair is then an expected "no", and the matrix runs it
    to confirm), or ``None`` when the participant has no such mode at all.
    """

    format: str | None
    why: str = ""
    args: tuple[str, ...] = ()


@dataclass(frozen=True)
class Participant:
    id: str
    name: str
    reference: bool
    repository: str
    style: str
    password_env: str | None
    version_args: tuple[str, ...]
    encrypt_class: str
    decrypt_class: str
    modes: dict[str, ModeSpec]
    source: str
    sources: dict[str, dict]
    env: dict[str, str]
    openssl_legacy: bool
    runtime: tuple[str, ...]
    argv_lossy: dict[str, str] = field(default_factory=dict)
    notes: str = ""

    def mode(self, mode: str) -> ModeSpec:
        return self.modes[mode]

    @property
    def has_alternate_transport(self) -> bool:
        """Password through an environment variable and values through files."""
        return self.style == "family" and bool(self.password_env)


def _mode_specs(raw: dict, pid: str) -> dict[str, ModeSpec]:
    specs: dict[str, ModeSpec] = {}
    unknown = set(raw) - set(MODES)
    if unknown:
        raise ValueError(f"{pid}: unknown mode(s) {sorted(unknown)}")
    for mode in MODES:
        entry = raw.get(mode, {"format": FAMILY})
        fmt = entry.get("format", FAMILY)
        why = entry.get("why", "")
        if fmt != FAMILY and not why:
            raise ValueError(f"{pid}: mode {mode} is not the family format, so it needs a 'why'")
        specs[mode] = ModeSpec(format=fmt, why=why, args=tuple(entry.get("args", ())))
    return specs


def _participant(raw: dict) -> Participant:
    pid = raw["id"]
    cli = raw.get("cli", {})
    style = cli.get("style", "family")
    if style not in STYLES:
        raise ValueError(f"{pid}: unknown cli style {style!r}")
    sources = raw.get("sources", {})
    source = raw.get("source", "release")
    if source not in sources:
        raise ValueError(f"{pid}: source {source!r} is not one of {sorted(sources)}")
    for name, spec in sources.items():
        if spec.get("kind") not in SOURCE_KINDS:
            raise ValueError(f"{pid}: source {name} has unknown kind {spec.get('kind')!r}")
    if style == "jasypt-cli" and not (cli.get("encrypt_class") and cli.get("decrypt_class")):
        raise ValueError(f"{pid}: style jasypt-cli needs encrypt_class and decrypt_class")
    return Participant(
        id=pid,
        name=raw.get("name", pid),
        reference=bool(raw.get("reference", False)),
        repository=raw.get("repository", ""),
        style=style,
        password_env=cli.get("password_env"),
        version_args=tuple(cli.get("version_args", ())),
        encrypt_class=cli.get("encrypt_class", ""),
        decrypt_class=cli.get("decrypt_class", ""),
        modes=_mode_specs(raw.get("modes", {}), pid),
        source=source,
        sources=sources,
        env=dict(raw.get("env", {})),
        openssl_legacy=bool(raw.get("openssl_legacy", False)),
        runtime=tuple(raw.get("runtime", ())),
        argv_lossy=dict(raw.get("argv_lossy", {})),
        notes=raw.get("notes", ""),
    )


def load(path: str | Path) -> list[Participant]:
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    participants = [_participant(p) for p in doc["participants"]]
    ids = [p.id for p in participants]
    if len(ids) != len(set(ids)):
        raise ValueError(f"duplicate participant ids in {path}: {ids}")
    if sum(p.reference for p in participants) > 1:
        raise ValueError("at most one participant can be the reference")
    return participants


def select(participants: list[Participant], ids: list[str] | None) -> list[Participant]:
    if not ids:
        return participants
    known = {p.id: p for p in participants}
    unknown = [i for i in ids if i not in known]
    if unknown:
        raise ValueError(f"unknown participant(s) {unknown}; known: {sorted(known)}")
    return [known[i] for i in ids]
