"""The matrix: every participant encrypts, every participant decrypts.

For each mode, encrypting participant, plaintext and password the value is
encrypted once, then every participant decrypts it and the result is compared
byte for byte. Every cell ends as one of:

* PASS         decrypted to exactly the plaintext;
* FAIL         anything else where a PASS was expected (or a documented "no"
               turned out to be a "yes");
* SKIP         not run, with the reason (a missing participant is a SKIP,
               never silence);
* EXPECTED-NO  the two sides write different formats by design, with the
               reason. Where both sides can run, the cell is run anyway and
               only counts as EXPECTED-NO when the plaintext indeed does not
               come back.
"""

from __future__ import annotations

import concurrent.futures as cf
import datetime as dt
import os
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path

from . import invoke, platforms
from .data import FAMILY, MODES, Participant
from .inputs import PROBE_PASSWORD, PROBE_TEXT, Value
from .invoke import Installed, OpResult, Plan

PASS, FAIL, SKIP, EXPECTED_NO = "PASS", "FAIL", "SKIP", "EXPECTED-NO"
STATUSES = (PASS, FAIL, SKIP, EXPECTED_NO)

SABOTAGES = ("wrong-password", "mismatched-modes")


@dataclass
class Transport:
    """What the probes found out about a participant's command line here."""

    args: str = "not probed"  # "intact" | "lossy" | "unknown" | "not probed" | "declared lossy"
    stdout: str = "not probed"
    des: str = "not probed"  # "works" | "fails: ..." | "not probed"
    detail: str = ""

    @property
    def args_lossy(self) -> bool:
        return self.args in ("lossy", "declared lossy")

    @property
    def stdout_lossy(self) -> bool:
        return self.stdout == "lossy"


@dataclass
class Cell:
    mode: str
    encryptor: str
    decryptor: str
    plaintext: str
    password: str
    status: str
    reason: str = ""
    attribution: str = ""
    transport: str = ""
    expected_pass: bool = False
    fallback: bool = False
    evidence: dict = field(default_factory=dict)


@dataclass
class MatrixResult:
    started: str
    finished: str
    environment: dict
    participants: list[dict]
    cells: list[Cell]
    sabotage: str | None
    strict_violations: list[str]
    plaintexts: list[str]
    passwords: list[str]
    modes: list[str]

    def count(self, status: str) -> int:
        return sum(1 for c in self.cells if c.status == status)

    def exit_code(self, strict: bool) -> int:
        if self.count(FAIL):
            return 1
        if strict and self.strict_violations:
            return 1
        return 0


@dataclass
class _Encryption:
    mode: str
    encryptor: str
    plaintext: Value
    password: Value
    status: str  # "ok" | "failed" | "skip" | "none"
    reason: str = ""
    op: OpResult | None = None
    plan: Plan | None = None


class _Workdirs:
    def __init__(self, root: Path):
        self.root = root
        self.n = 0
        self.lock = threading.Lock()

    def new(self) -> Path:
        with self.lock:
            self.n += 1
            n = self.n
        path = self.root / f"op{n:05d}"
        path.mkdir()
        return path


# ── transport probes ─────────────────────────────────────────────────────────


def probe_transport(inst: Installed, work: _Workdirs) -> Transport:
    """Find out whether this CLI receives and prints non-ASCII text intact here.

    A CLI that mangles ``-p`` still round-trips with itself, so a self round
    trip through arguments proves nothing. Instead the probe encrypts through
    one channel and decrypts through another:

    * control: password in the environment, values in files, both ways;
    * args:    encrypt with ``-p``/``-v``, decrypt through the control channel;
    * stdout:  encrypt through the control channel, decrypt to stdout.
    """
    p = inst.participant
    t = Transport()
    if p.style != "family":
        reason = p.argv_lossy.get(platforms.os_name())
        t.args = "declared lossy" if reason else "not probed"
        t.detail = reason or ""
        t.des = "not probed"
        return t

    t.des = _probe_des(inst, work)
    if not p.has_alternate_transport:
        return t

    mode = next((m for m in MODES if p.mode(m).format == FAMILY), None)
    if mode is None:
        return t
    env_file = Plan(password="env", value="file", output="file")

    control = invoke.encrypt(inst, mode, PROBE_PASSWORD, PROBE_TEXT, env_file, work.new())
    back = invoke.decrypt(inst, mode, PROBE_PASSWORD, control.value or "", env_file, work.new()) if control.ok else None
    if not (control.ok and back and back.output == PROBE_TEXT.encode("utf-8")):
        t.args = t.stdout = "unknown"
        t.detail = "does not round-trip non-ASCII text with itself through env + files: " + (
            control.problem or (back.problem if back else "") or "wrong text"
        )
        return t

    via_args = invoke.encrypt(inst, mode, PROBE_PASSWORD, PROBE_TEXT, Plan(), work.new())
    back = invoke.decrypt(inst, mode, PROBE_PASSWORD, via_args.value or "", env_file, work.new()) if via_args.ok else None
    t.args = "intact" if back and back.output == PROBE_TEXT.encode("utf-8") else "lossy"

    ascii_pw = "probe-ascii-password"
    enc = invoke.encrypt(inst, mode, ascii_pw, PROBE_TEXT, Plan(password="env", value="file"), work.new())
    out = invoke.decrypt(inst, mode, ascii_pw, enc.value or "", Plan(password="env"), work.new()) if enc.ok else None
    t.stdout = "intact" if out and out.ok and out.output == PROBE_TEXT.encode("utf-8") else "lossy"
    return t


def _probe_des(inst: Installed, work: _Workdirs) -> str:
    if inst.participant.mode("jasypt").format != FAMILY:
        return "not probed"
    enc = invoke.encrypt(inst, "jasypt", "probe-des", "probe", Plan(), work.new())
    if not enc.ok:
        return "fails: " + enc.problem
    dec = invoke.decrypt(inst, "jasypt", "probe-des", enc.value or "", Plan(), work.new())
    if dec.ok and dec.output == b"probe":
        return "works"
    return "fails: " + (dec.problem or "wrong text")


# ── planning ─────────────────────────────────────────────────────────────────


def _no_alternative(p: Participant, t: Transport) -> str:
    why = t.detail or "its command line does not carry non-ASCII text intact on this platform"
    return f"{p.name}: {why}; this cell needs non-ASCII text on its command line"


def plan_encrypt(p: Participant, t: Transport, password: str, value: str) -> Plan | str:
    if not t.args_lossy or (password.isascii() and value.isascii()):
        return Plan()
    if not p.has_alternate_transport:
        return _no_alternative(p, t)
    return Plan(password="arg" if password.isascii() else "env", value="arg" if value.isascii() else "file")


def plan_decrypt(p: Participant, t: Transport, password: str, plaintext: str) -> Plan | str:
    pw_alt = t.args_lossy and not password.isascii()
    out_alt = t.stdout_lossy and not plaintext.isascii()
    if not (pw_alt or out_alt):
        return Plan()
    if not p.has_alternate_transport:
        return _no_alternative(p, t)
    return Plan(password="env" if pw_alt else "arg", output="file" if out_alt else "stdout")


# ── attribution ──────────────────────────────────────────────────────────────


def attribute(expected: str, op: OpResult, dec_transport: Transport | None) -> str:
    """Say what a wrong decryption most likely is: encoding, environment or format."""
    out = op.output or b""
    stderr = b"".join(p.stderr for p in op.procs).decode("utf-8", errors="replace").lower()
    if any(s in stderr for s in ("0308010c", "unsupported", "legacy provider", "des-cbc")):
        return "environment: the runtime refused the cipher (DES needs the OpenSSL legacy provider)"
    if not expected.isascii() and out:
        utf8 = expected.encode("utf-8")
        for codec in ("cp1252", "latin-1", "cp437", "cp850"):
            try:
                if out == utf8.decode(codec, errors="strict").encode("utf-8"):
                    return f"encoding: the output is the UTF-8 text read as {codec} (mojibake); the wire format matched"
            except UnicodeDecodeError:
                pass
            try:
                if out == expected.encode(codec, errors="replace"):
                    return f"encoding: the output was written in {codec}; the wire format matched"
            except LookupError:
                pass
        if b"?" in out and len(out.decode("utf-8", errors="replace")) == len(expected):
            return "encoding: non-ASCII characters came back as '?' (a code page on the way in or out)"
    if dec_transport and (dec_transport.args in ("unknown",) or dec_transport.stdout == "unknown"):
        return "unclear: the decrypting CLI could not be probed on this platform"
    return "format: the decryption ran through intact transports and returned something else"


# ── the run ──────────────────────────────────────────────────────────────────


def _sabotaged(mode: str, password: str, sabotage: str | None) -> tuple[str, str]:
    if sabotage == "wrong-password":
        return mode, password + "-sabotaged"
    if sabotage == "mismatched-modes":
        return MODES[(MODES.index(mode) + 1) % len(MODES)], password
    return mode, password


def run(
    participants: list[Participant],
    installed: dict[str, Installed],
    missing: dict[str, str],
    modes: list[str],
    plaintexts: tuple[Value, ...],
    passwords: tuple[Value, ...],
    jobs: int,
    sabotage: str | None = None,
    hide_paths: dict[str, str] | None = None,
    log=print,
) -> MatrixResult:
    if sabotage and sabotage not in SABOTAGES:
        raise ValueError(f"unknown sabotage {sabotage!r}")
    hide_paths = hide_paths or {}
    started = dt.datetime.now(dt.timezone.utc)
    jobs = max(1, jobs)

    with tempfile.TemporaryDirectory(prefix="compat-") as tmp:
        work = _Workdirs(Path(tmp))
        show = dict(hide_paths)
        show[tmp] = "$TMP"

        # 1. probes
        transports: dict[str, Transport] = {}
        with cf.ThreadPoolExecutor(jobs) as pool:
            futures = {pool.submit(probe_transport, inst, work): pid for pid, inst in installed.items()}
            for fut in cf.as_completed(futures):
                transports[futures[fut]] = fut.result()
        log(f"probes done for {len(transports)} participant(s)")

        # 2. encryptions
        encs: list[_Encryption] = []
        for mode in modes:
            for p in participants:
                for pt in plaintexts:
                    for pw in passwords:
                        e = _Encryption(mode, p.id, pt, pw, "ok")
                        spec = p.mode(mode)
                        if p.id in missing:
                            e.status, e.reason = "skip", f"{p.name} is not installed: {missing[p.id]}"
                        elif spec.format is None:
                            e.status, e.reason = "none", f"{p.name}: {spec.why}"
                        else:
                            plan = plan_encrypt(p, transports[p.id], pw.text, pt.text)
                            if isinstance(plan, str):
                                e.status, e.reason = "skip", plan
                            else:
                                e.plan = plan
                        encs.append(e)

        def do_encrypt(e: _Encryption) -> None:
            e.op = invoke.encrypt(installed[e.encryptor], e.mode, e.password.text, e.plaintext.text, e.plan or Plan(), work.new())
            if not e.op.ok:
                e.status, e.reason = "failed", e.op.problem

        todo = [e for e in encs if e.status == "ok"]
        with cf.ThreadPoolExecutor(jobs) as pool:
            list(pool.map(do_encrypt, todo))
        log(f"{len(todo)} encryption(s) done")

        # 3. decryptions
        by_id = {p.id: p for p in participants}
        cells: list[Cell] = []
        runs: list[tuple[Cell, _Encryption, Plan, str, str]] = []
        for e in encs:
            enc_p = by_id[e.encryptor]
            enc_spec = enc_p.mode(e.mode)
            for dec_p in participants:
                dec_mode, dec_pw = _sabotaged(e.mode, e.password.text, sabotage)
                dec_spec_now = dec_p.mode(dec_mode)
                expected_pass = (
                    enc_spec.format is not None
                    and dec_p.mode(e.mode).format is not None
                    and enc_spec.format == dec_p.mode(e.mode).format
                )
                cell = Cell(e.mode, e.encryptor, dec_p.id, e.plaintext.id, e.password.id, SKIP, expected_pass=expected_pass)
                cells.append(cell)
                if e.status == "none":
                    cell.status, cell.reason = EXPECTED_NO, e.reason
                    continue
                if dec_p.mode(e.mode).format is None:
                    cell.status, cell.reason = EXPECTED_NO, f"{dec_p.name}: {dec_p.mode(e.mode).why}"
                    continue
                if e.status == "skip":
                    cell.reason = e.reason
                    continue
                if e.status == "failed":
                    cell.status, cell.reason = FAIL, f"{enc_p.name} could not encrypt: {e.reason}"
                    cell.attribution = "encryptor"
                    cell.evidence = _evidence(e, None, show)
                    continue
                if dec_p.id in missing:
                    cell.reason = f"{dec_p.name} is not installed: {missing[dec_p.id]}"
                    continue
                if dec_spec_now.format is None:
                    # Only reachable under the mismatched-modes sabotage.
                    cell.status, cell.reason = EXPECTED_NO, f"{dec_p.name}: {dec_spec_now.why}"
                    continue
                plan = plan_decrypt(dec_p, transports[dec_p.id], dec_pw, e.plaintext.text)
                if isinstance(plan, str):
                    cell.reason = plan
                    continue
                runs.append((cell, e, plan, dec_mode, dec_pw))

        def do_decrypt(item: tuple[Cell, _Encryption, Plan, str, str]) -> None:
            cell, e, plan, dec_mode, dec_pw = item
            op = invoke.decrypt(installed[cell.decryptor], dec_mode, dec_pw, e.op.value or "", plan, work.new())
            _judge(cell, e, op, plan, by_id, transports, show)

        with cf.ThreadPoolExecutor(jobs) as pool:
            list(pool.map(do_decrypt, runs))
        log(f"{len(runs)} decryption(s) done")

    finished = dt.datetime.now(dt.timezone.utc)
    info = []
    for p in participants:
        inst = installed.get(p.id)
        t = transports.get(p.id)
        info.append({
            "id": p.id,
            "name": p.name,
            "reference": p.reference,
            "installed": inst is not None,
            "missing": missing.get(p.id, ""),
            "version": inst.version if inst else "",
            "cli_version": inst.cli_version if inst else "",
            "provenance": inst.provenance if inst else "",
            "runtime": inst.runtime if inst else "",
            "notes": inst.notes if inst else [],
            "transport": vars(t) if t else {},
        })

    violations = [f"{p['name']} is not installed: {p['missing']}" for p in info if not p["installed"]]
    skips = [c for c in cells if c.status == SKIP]
    if skips:
        violations.append(f"{len(skips)} cell(s) were skipped")
    fallbacks = [c for c in cells if c.fallback]
    if fallbacks:
        violations.append(f"{len(fallbacks)} cell(s) needed the env/file transport because arguments or output lost non-ASCII text")
    for p in info:
        des = p["transport"].get("des", "")
        if des.startswith("fails"):
            violations.append(f"{p['name']}: DES does not work here ({des})")

    return MatrixResult(
        started=started.isoformat(timespec="seconds"),
        finished=finished.isoformat(timespec="seconds"),
        environment=platforms.describe(),
        participants=info,
        cells=cells,
        sabotage=sabotage,
        strict_violations=violations,
        plaintexts=[v.id for v in plaintexts],
        passwords=[v.id for v in passwords],
        modes=list(modes),
    )


def _judge(cell: Cell, e: _Encryption, op: OpResult, plan: Plan, by_id: dict[str, Participant],
           transports: dict[str, Transport], show: dict[str, str]) -> None:
    expected = e.plaintext.text
    cell.transport = f"enc[{e.op.transport}] dec[{op.transport}]" if e.op else op.transport
    cell.fallback = plan.is_fallback or bool(e.plan and e.plan.is_fallback)
    got_it = op.ok and op.output == expected.encode("utf-8")
    enc_p, dec_p = by_id[cell.encryptor], by_id[cell.decryptor]
    if cell.expected_pass:
        if got_it:
            cell.status = PASS
            if cell.fallback:
                cell.reason = "passed through the env/file transport (arguments or output lose non-ASCII text here)"
            return
        cell.status = FAIL
        cell.reason = op.problem or "decrypted to different text"
        cell.attribution = attribute(expected, op, transports.get(cell.decryptor))
    else:
        other = enc_p if enc_p.mode(cell.mode).format != FAMILY else dec_p
        why = other.mode(cell.mode).why
        if got_it:
            cell.status = FAIL
            cell.reason = f"documented as unreadable ({why}), but {dec_p.name} decrypted {enc_p.name}'s value"
            cell.attribution = "documentation: the expected 'no' is wrong"
        else:
            cell.status = EXPECTED_NO
            cell.reason = f"{why} (ran: {op.problem or 'different text came back'})"
    cell.evidence = _evidence(e, op, show)


def _evidence(e: _Encryption, op: OpResult | None, show: dict[str, str]) -> dict:
    ev: dict = {"plaintext": e.plaintext.text, "password": e.password.text}
    if e.op:
        ev["encrypt"] = [invoke.display(p.argv, p.env, show) for p in e.op.procs]
        ev["encrypted"] = e.op.value
        if not e.op.ok:
            ev["encrypt_stderr"] = b"".join(p.stderr for p in e.op.procs).decode("utf-8", errors="replace")[-1000:]
    if op:
        ev["decrypt"] = [invoke.display(p.argv, p.env, show) for p in op.procs]
        out = op.output if op.output is not None else b""
        ev["expected_utf8_hex"] = e.plaintext.text.encode("utf-8").hex()
        ev["actual_utf8_hex"] = out.hex()
        ev["actual"] = out.decode("utf-8", errors="backslashreplace")
        ev["exit_codes"] = [p.returncode for p in op.procs]
        stderr = b"".join(p.stderr for p in op.procs).decode("utf-8", errors="replace").strip()
        if stderr:
            ev["stderr"] = stderr[-1000:]
    return ev


def default_jobs() -> int:
    return max(2, min(16, (os.cpu_count() or 2) * 2))
