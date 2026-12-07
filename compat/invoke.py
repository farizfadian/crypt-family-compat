"""Starting a participant's CLI and reading what it wrote.

Everything here deals in bytes. A participant's output is compared with the
UTF-8 bytes of the expected plaintext, minus one line terminator, and nothing
else is forgiven: no strip(), no decoding with errors="replace".

Three ways to hand text to a family CLI ("transports"):

* arguments: ``-p <password> -v <value>`` and the result on stdout;
* the password in the participant's environment variable instead of ``-p``;
* values in a ``KEY=VALUE`` file through ``encrypt-file`` / ``decrypt-file``.

The first is what the matrix normally uses. The others exist because some
platforms damage non-ASCII arguments or output before a CLI sees them (Java on
Windows, for one). That is a property of the platform, not of the wire format,
and the matrix must be able to tell the two apart.
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .data import MODE_FLAGS, Participant

TIMEOUT_SECONDS = 180
ENC_RE = re.compile(r"^ENC\([A-Za-z0-9+/]+={0,2}\)$")
BASE64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
FILE_KEY = "COMPAT_VALUE"


@dataclass
class Proc:
    argv: list[str]
    env: dict[str, str]
    returncode: int | None
    stdout: bytes
    stderr: bytes
    error: str = ""

    def problem(self) -> str:
        if self.error:
            return self.error
        if self.returncode != 0:
            return f"exit code {self.returncode}: {first_line(self.stderr) or first_line(self.stdout) or '(no output)'}"
        return ""


@dataclass
class Installed:
    """A participant as installed on this machine (an entry of the manifest)."""

    participant: Participant
    command: list[str]
    env: dict[str, str] = field(default_factory=dict)
    version: str = ""
    cli_version: str = ""
    provenance: str = ""
    runtime: str = ""
    notes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Plan:
    """How one encrypt or decrypt call passes its text."""

    password: str = "arg"  # "arg" | "env"
    value: str = "arg"  # encrypt input: "arg" | "file"
    output: str = "stdout"  # decrypt output: "stdout" | "file"

    @property
    def is_fallback(self) -> bool:
        return self != Plan()

    def label(self, op: str) -> str:
        if op == "encrypt":
            parts = ["pw " + self.password, "value " + self.value]
        else:
            parts = ["pw " + self.password, "out " + self.output]
        return ", ".join(parts)


@dataclass
class OpResult:
    ok: bool
    procs: list[Proc]
    transport: str
    value: str | None = None  # encrypt: the ENC(...) value
    output: bytes | None = None  # decrypt: the bytes it produced
    problem: str = ""


def first_line(data: bytes) -> str:
    for line in data.decode("utf-8", errors="replace").splitlines():
        if line.strip():
            return line.strip()[:300]
    return ""


def strip_eol(data: bytes) -> bytes:
    """Remove exactly one trailing line terminator, nothing else."""
    if data.endswith(b"\r\n"):
        return data[:-2]
    if data.endswith(b"\n"):
        return data[:-1]
    return data


def base_env(extra: dict[str, str]) -> dict[str, str]:
    env = dict(os.environ)
    # A password left in the caller's environment must never reach a cell.
    for name in list(env):
        if name.upper().endswith("CRYPT_PASSWORD"):
            del env[name]
    env.update(extra)
    return env


def execute(argv: list[str], extra_env: dict[str, str], cwd: str | None = None, timeout: int = TIMEOUT_SECONDS) -> Proc:
    try:
        done = subprocess.run(
            argv,
            env=base_env(extra_env),
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return Proc(argv, extra_env, None, exc.stdout or b"", exc.stderr or b"", f"timed out after {timeout}s")
    except OSError as exc:
        return Proc(argv, extra_env, None, b"", b"", f"could not start: {exc}")
    return Proc(argv, extra_env, done.returncode, done.stdout, done.stderr)


def display(argv: list[str], env: dict[str, str], replacements: dict[str, str]) -> str:
    """A command line a person can read and re-run, with local paths hidden."""

    def clean(text: str) -> str:
        for old, new in replacements.items():
            if old:
                text = text.replace(old, new)
        return text

    cleaned = [clean(a) for a in argv]
    if cleaned and os.path.isabs(cleaned[0]):
        # A runtime outside the install directory (java, php, node): its
        # name is enough, its location is this machine's business.
        cleaned[0] = os.path.basename(cleaned[0])
    words = [shlex.quote(a) for a in cleaned]
    shown_env = [f"{k}={shlex.quote(clean(v))}" for k, v in env.items()]
    return " ".join(shown_env + words)


def _read_file_value(path: Path) -> bytes | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    prefix = FILE_KEY.encode("ascii") + b"="
    for line in data.split(b"\n"):
        if line.startswith(prefix):
            return line[len(prefix):].rstrip(b"\r")
    return None


def _write_file_value(path: Path, value: str) -> None:
    path.write_bytes(f"{FILE_KEY}={value}\n".encode("utf-8"))


# ── family style ───────────────────────────────────────────────────────────


def _password_parts(inst: Installed, plan: Plan, password: str) -> tuple[list[str], dict[str, str]]:
    env = dict(inst.env)
    if plan.password == "env":
        env[inst.participant.password_env or ""] = password
        return [], env
    return ["-p", password], env


def family_encrypt(inst: Installed, mode: str, password: str, value: str, plan: Plan, workdir: Path) -> OpResult:
    pw_args, env = _password_parts(inst, plan, password)
    flags = MODE_FLAGS[mode]
    transport = plan.label("encrypt")
    if plan.value == "arg":
        proc = execute(inst.command + ["encrypt", *pw_args, "-v", value, *flags], env)
        out = strip_eol(proc.stdout)
    else:
        src, dst = workdir / "plain.env", workdir / "encrypted.env"
        _write_file_value(src, value)
        proc = execute(inst.command + ["encrypt-file", *pw_args, "-i", str(src), "-o", str(dst), *flags], env)
        out = _read_file_value(dst) or b""
    if proc.problem():
        return OpResult(False, [proc], transport, problem=proc.problem())
    text = out.decode("ascii", errors="replace")
    if not ENC_RE.match(text):
        return OpResult(False, [proc], transport, problem=f"output is not an ENC(...) value: {text[:120]!r}")
    return OpResult(True, [proc], transport, value=text)


def family_decrypt(inst: Installed, mode: str, password: str, enc: str, plan: Plan, workdir: Path) -> OpResult:
    pw_args, env = _password_parts(inst, plan, password)
    flags = MODE_FLAGS[mode]
    transport = plan.label("decrypt")
    if plan.output == "stdout":
        proc = execute(inst.command + ["decrypt", *pw_args, "-v", enc, *flags], env)
        out: bytes | None = strip_eol(proc.stdout)
    else:
        src, dst = workdir / "encrypted.env", workdir / "plain.env"
        _write_file_value(src, enc)
        proc = execute(inst.command + ["decrypt-file", *pw_args, "-i", str(src), "-o", str(dst), *flags], env)
        # decrypt-file keeps a value it cannot decrypt and still exits 0:
        # only the content tells.
        out = _read_file_value(dst)
    return OpResult(not proc.problem() and out is not None, [proc], transport, output=out,
                    problem=proc.problem() or ("" if out is not None else "no output line"))


# ── Java Jasypt's own CLI ────────────────────────────────────────────────────


def jasypt_encrypt(inst: Installed, mode: str, password: str, value: str, plan: Plan, workdir: Path) -> OpResult:
    spec = inst.participant.mode(mode)
    argv = inst.command + [inst.participant.encrypt_class, f"input={value}", f"password={password}", "verbose=false", *spec.args]
    proc = execute(argv, dict(inst.env))
    out = strip_eol(proc.stdout).decode("ascii", errors="replace").strip("\r\n")
    # The CLI exits 0 even after an error, so the output is the only signal.
    if proc.problem():
        return OpResult(False, [proc], "args", problem=proc.problem())
    if not BASE64_RE.match(out):
        return OpResult(False, [proc], "args",
                        problem=f"no base64 value on stdout: {out[:120]!r} {first_line(proc.stderr)!r}")
    return OpResult(True, [proc], "args", value=f"ENC({out})")


def jasypt_decrypt(inst: Installed, mode: str, password: str, enc: str, plan: Plan, workdir: Path) -> OpResult:
    spec = inst.participant.mode(mode)
    inner = enc[4:-1] if enc.startswith("ENC(") and enc.endswith(")") else enc
    argv = inst.command + [inst.participant.decrypt_class, f"input={inner}", f"password={password}", "verbose=false", *spec.args]
    proc = execute(argv, dict(inst.env))
    return OpResult(not proc.problem(), [proc], "args", output=strip_eol(proc.stdout), problem=proc.problem())


def encrypt(inst: Installed, mode: str, password: str, value: str, plan: Plan, workdir: Path) -> OpResult:
    fn = jasypt_encrypt if inst.participant.style == "jasypt-cli" else family_encrypt
    return fn(inst, mode, password, value, plan, workdir)


def decrypt(inst: Installed, mode: str, password: str, enc: str, plan: Plan, workdir: Path) -> OpResult:
    fn = jasypt_decrypt if inst.participant.style == "jasypt-cli" else family_decrypt
    return fn(inst, mode, password, enc, plan, workdir)
