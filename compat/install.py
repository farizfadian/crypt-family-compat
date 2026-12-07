"""Installing participants from a registry release or a git ref.

Each participant goes into its own folder under the install directory and
nothing is taken from PATH except language runtimes and build tools. Every
downloaded artifact is checked against a pin from participants.json:

* GitHub release assets and plain URLs: sha256;
* npm: the tarball's sha512 integrity;
* PyPI: the wheel's sha256;
* Packagist: the git commit composer installed;
* git: the commit the ref resolved to is recorded.

The result is ``manifest.json`` in the install directory, which ``run`` reads.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from . import platforms
from .data import Participant
from .invoke import Installed, first_line

USER_AGENT = "crypt-family-compat (+https://github.com/farizfadian/crypt-family-compat)"

OPENSSL_LEGACY_CNF = """openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
[provider_sect]
default = default_sect
legacy = legacy_sect
[default_sect]
activate = 1
[legacy_sect]
activate = 1
"""


class InstallError(RuntimeError):
    pass


# ── helpers ──────────────────────────────────────────────────────────────────


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download(url: str, dest: Path, sha256: str | None = None, attempts: int = 3) -> None:
    last: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=120) as resp, open(dest, "wb") as fh:
                shutil.copyfileobj(resp, fh)
            break
        except OSError as exc:  # URLError is an OSError
            last = exc
            time.sleep(2 * attempt)
    else:
        raise InstallError(f"download failed after {attempts} attempts: {url}: {last}")
    if sha256:
        got = sha256_file(dest)
        if got != sha256:
            dest.unlink(missing_ok=True)
            raise InstallError(f"sha256 mismatch for {url}: expected {sha256}, got {got}")


def step(argv: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> str:
    argv = [platforms.resolve_program(argv[0])] + argv[1:]
    full_env = dict(os.environ)
    full_env.update(env or {})
    try:
        done = subprocess.run(argv, cwd=cwd, env=full_env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=1800, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise InstallError(f"{' '.join(argv[:3])}…: {exc}") from exc
    text = done.stdout.decode("utf-8", errors="replace")
    if done.returncode != 0:
        tail = "\n".join(text.strip().splitlines()[-15:])
        raise InstallError(f"`{' '.join(argv[:4])}…` exited {done.returncode}:\n{tail}")
    return text


def venv_paths(out: Path) -> tuple[Path, Path]:
    venv = out / "venv"
    if platforms.os_name() == "windows":
        return venv / "Scripts" / "python.exe", venv / "Scripts"
    return venv / "bin" / "python", venv / "bin"


def context(out: Path, src: Path | None = None, asset: Path | None = None) -> dict[str, str]:
    venv_python, venv_bin = venv_paths(out)
    ctx = {
        "out": out.as_posix(),
        "exe": platforms.exe_suffix(),
        "python": Path(sys.executable).as_posix(),
        "venv_python": venv_python.as_posix(),
        "venv_bin": venv_bin.as_posix(),
    }
    if src:
        ctx["src"] = src.as_posix()
        ctx["mvnw"] = (src / ("mvnw.cmd" if platforms.os_name() == "windows" else "mvnw")).as_posix()
    if asset:
        ctx["asset"] = asset.as_posix()
    return ctx


def expand(items: list[str], ctx: dict[str, str]) -> list[str]:
    try:
        return [s.format_map(ctx) for s in items]
    except KeyError as exc:
        raise InstallError(f"unknown placeholder {exc} in {items}") from exc


def real_program(argv: list[str]) -> list[str]:
    """Resolve the program to a real executable, never a .cmd/.bat wrapper."""
    prog = argv[0]
    if os.path.dirname(prog):
        path = os.path.normpath(prog)
    else:
        path = shutil.which(prog) or prog
        if Path(path).stem.lower() == "php":
            # A package-manager shim (scoop, for one) stands in front of the
            # real php.exe; ask PHP where it lives.
            try:
                real = step([path, "-r", "echo PHP_BINARY;"]).strip()
                if real:
                    path = real
            except InstallError:
                pass
    if path.lower().endswith((".cmd", ".bat")):
        raise InstallError(f"{prog} resolves to {path}: participants are never started through a .cmd/.bat wrapper")
    return [path] + argv[1:]


# ── source kinds ─────────────────────────────────────────────────────────────


def _github_asset(p: Participant, spec: dict, out: Path) -> tuple[list[str], str, str]:
    assets = spec["assets"]
    key = platforms.platform_key()
    asset = assets.get(key) or assets.get("any")
    if not asset:
        raise InstallError(f"no release asset for platform {key} (have: {', '.join(sorted(assets))})")
    url = f"https://github.com/{spec['repo']}/releases/download/{spec['tag']}/{asset['name']}"
    path = out / asset["name"]
    download(url, path, asset["sha256"])
    if platforms.os_name() != "windows":
        path.chmod(0o755)
    provenance = f"GitHub release {spec['repo']} {spec['tag']}, asset `{asset['name']}`, sha256 `{asset['sha256'][:12]}…` verified"
    return expand(spec["command"], context(out, asset=path)), provenance, spec.get("version", "")


def _url(p: Participant, spec: dict, out: Path) -> tuple[list[str], str, str]:
    name = spec["url"].rsplit("/", 1)[-1]
    path = out / name
    download(spec["url"], path, spec["sha256"])
    provenance = f"{spec.get('label', spec['url'])}, sha256 `{spec['sha256'][:12]}…` verified"
    return expand(spec["command"], context(out, asset=path)), provenance, spec.get("version", "")


def _npm(p: Participant, spec: dict, out: Path) -> tuple[list[str], str, str]:
    pkg, version = spec["package"], spec["version"]
    packed = step(["npm", "pack", f"{pkg}@{version}", "--pack-destination", str(out), "--json"], cwd=out)
    filename = json.loads(packed[packed.index("["):])[0]["filename"]
    tarball = out / filename
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(tarball.read_bytes()).digest()).decode("ascii")
    if integrity != spec["integrity"]:
        raise InstallError(f"npm tarball integrity mismatch: expected {spec['integrity']}, got {integrity}")
    step(["npm", "install", "--prefix", str(out), "--no-save", "--no-package-lock", "--no-audit", "--no-fund",
          "--ignore-scripts", str(tarball)], cwd=out)
    installed = json.loads((out / "node_modules" / pkg / "package.json").read_text(encoding="utf-8"))["version"]
    if installed != version:
        raise InstallError(f"npm installed {pkg} {installed}, expected {version}")
    provenance = f"npm `{pkg}@{version}`, tarball sha512 `{spec['integrity'][7:19]}…` verified"
    return expand(spec["command"], context(out)), provenance, version


def _pypi(p: Participant, spec: dict, out: Path) -> tuple[list[str], str, str]:
    pkg, version = spec["package"], spec["version"]
    step([sys.executable, "-m", "venv", str(out / "venv")])
    venv_python, _ = venv_paths(out)
    dist = out / "dist"
    dist.mkdir(exist_ok=True)
    step([str(venv_python), "-m", "pip", "download", "--quiet", "--disable-pip-version-check", "--no-deps",
          "--only-binary=:all:", "--dest", str(dist), f"{pkg}=={version}"])
    wheels = list(dist.glob("*.whl"))
    if len(wheels) != 1:
        raise InstallError(f"expected one wheel for {pkg}=={version}, found {[w.name for w in wheels]}")
    got = sha256_file(wheels[0])
    if got != spec["wheel_sha256"]:
        raise InstallError(f"wheel sha256 mismatch: expected {spec['wheel_sha256']}, got {got}")
    step([str(venv_python), "-m", "pip", "install", "--quiet", "--disable-pip-version-check", str(wheels[0])])
    installed = step([str(venv_python), "-c",
                      f"import importlib.metadata as m; print(m.version({pkg!r}))"]).strip()
    if installed != version:
        raise InstallError(f"pip installed {pkg} {installed}, expected {version}")
    provenance = f"PyPI `{pkg}=={version}`, wheel sha256 `{spec['wheel_sha256'][:12]}…` verified"
    return expand(spec["command"], context(out)), provenance, version


def _composer(p: Participant, spec: dict, out: Path) -> tuple[list[str], str, str]:
    pkg, version, reference = spec["package"], spec["version"], spec["reference"]
    (out / "composer.json").write_text(json.dumps({"require": {pkg: version}}, indent=2) + "\n", encoding="utf-8")
    step(["composer", "update", "--no-interaction", "--no-progress", "--no-dev", "-d", str(out)])
    installed = json.loads((out / "vendor" / "composer" / "installed.json").read_text(encoding="utf-8"))
    packages = installed["packages"] if isinstance(installed, dict) else installed
    entry = next(x for x in packages if x["name"] == pkg)
    refs = {(entry.get("source") or {}).get("reference"), (entry.get("dist") or {}).get("reference")}
    if reference not in refs:
        raise InstallError(f"composer installed {pkg} at {refs}, expected commit {reference}")
    if entry["version_normalized"].split(".")[:3] != version.split(".")[:3]:
        raise InstallError(f"composer installed {pkg} {entry['version']}, expected {version}")
    provenance = f"Packagist `{pkg}` {version}, commit `{reference[:12]}` verified"
    return expand(spec["command"], context(out)), provenance, version


def _git(p: Participant, spec: dict, out: Path, ref_override: str | None) -> tuple[list[str], str, str]:
    ref = ref_override or spec["ref"]
    src = out / "src"
    step(["git", "clone", "--quiet", "--no-checkout", spec["url"], str(src)])
    step(["git", "-C", str(src), "checkout", "--quiet", "--detach", ref])
    commit = step(["git", "-C", str(src), "rev-parse", "HEAD"]).strip()
    ctx = context(out, src=src)
    for build in spec.get("build", []):
        step(expand(build, ctx), cwd=src)
    provenance = f"git `{spec['url']}` at `{ref}` = commit `{commit[:12]}`, built from source"
    return expand(spec["command"], ctx), provenance, spec.get("version", "")


def _command(p: Participant, spec: dict, out: Path) -> tuple[list[str], str, str]:
    return expand(spec["command"], context(out)), spec.get("label", "local command, not pinned"), spec.get("version", "")


# ── one participant, all participants ───────────────────────────────────────


def _environment(p: Participant, dest: Path, command: list[str]) -> tuple[dict[str, str], list[str]]:
    env = dict(p.env)
    notes: list[str] = []
    if p.openssl_legacy:
        cnf = dest / "openssl-legacy.cnf"
        cnf.write_text(OPENSSL_LEGACY_CNF, encoding="ascii")
        env["OPENSSL_CONF"] = str(cnf)
        if platforms.os_name() == "windows" and "OPENSSL_MODULES" not in os.environ:
            # PHP for Windows ships the legacy provider in extras/ssl, but
            # OpenSSL does not look there by itself.
            modules = Path(command[0]).parent / "extras" / "ssl"
            if modules.is_dir():
                env["OPENSSL_MODULES"] = str(modules)
                notes.append("OPENSSL_MODULES points at PHP's extras/ssl (Windows)")
    return env, notes


def install_one(p: Participant, dest: Path, source_override: str | None = None) -> Installed:
    source_name = p.source
    ref_override = None
    if source_override:
        source_name, _, ref_override = source_override.partition("@")
        ref_override = ref_override or None
    if source_name not in p.sources:
        raise InstallError(f"{p.id} has no source {source_name!r} (has: {', '.join(sorted(p.sources))})")
    spec = p.sources[source_name]
    if ref_override and spec["kind"] != "git":
        raise InstallError(f"a ref can only be given for a git source, not {spec['kind']}")

    out = dest / p.id
    if out.exists():
        _remove_tree(out)
    out.mkdir(parents=True)

    kind = spec["kind"]
    if kind == "github-asset":
        command, provenance, version = _github_asset(p, spec, out)
    elif kind == "url":
        command, provenance, version = _url(p, spec, out)
    elif kind == "npm":
        command, provenance, version = _npm(p, spec, out)
    elif kind == "pypi":
        command, provenance, version = _pypi(p, spec, out)
    elif kind == "composer":
        command, provenance, version = _composer(p, spec, out)
    elif kind == "git":
        command, provenance, version = _git(p, spec, out, ref_override)
    elif kind == "command":
        command, provenance, version = _command(p, spec, out)
    else:  # pragma: no cover - data.py validates kinds
        raise InstallError(f"unknown source kind {kind}")

    command = real_program(command)
    env, notes = _environment(p, dest, command)
    inst = Installed(participant=p, command=command, env=env, version=version, provenance=provenance, notes=notes)

    if p.version_args:
        proc = subprocess.run(command + list(p.version_args), env={**os.environ, **env}, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=120, check=False)
        line = first_line(proc.stdout) or first_line(proc.stderr)
        if proc.returncode != 0:
            raise InstallError(f"`{' '.join(p.version_args)}` failed (exit {proc.returncode}): {line}")
        inst.cli_version = line
        if version and version not in line:
            raise InstallError(f"expected version {version}, the CLI reports {line!r}")
        if not version:
            inst.version = line.split()[-1] if line else "?"
    if p.runtime:
        rt = real_program(expand(list(p.runtime), context(out)))
        proc = subprocess.run(rt, env={**os.environ, **env}, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=120, check=False)
        inst.runtime = first_line(proc.stdout) or first_line(proc.stderr)
    return inst


def _remove_tree(path: Path) -> None:
    def force(func, target, _exc):
        os.chmod(target, 0o700)  # read-only files (git objects on Windows)
        func(target)

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=force)
    else:
        shutil.rmtree(path, onerror=force)


def install_all(participants: list[Participant], dest: Path, overrides: dict[str, str], log=print) -> dict:
    dest.mkdir(parents=True, exist_ok=True)
    manifest = {
        "created": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "platform": platforms.platform_key(),
        "participants": {},
    }
    for p in participants:
        log(f"installing {p.name} ({overrides.get(p.id, p.source)}) ...")
        try:
            inst = install_one(p, dest, overrides.get(p.id))
        except (InstallError, OSError, KeyError, ValueError, StopIteration, subprocess.SubprocessError) as exc:
            log(f"  FAILED: {exc}")
            manifest["participants"][p.id] = {"installed": False, "error": str(exc).splitlines()[0][:400]}
            continue
        log(f"  {inst.version or '?'}: {inst.provenance}")
        manifest["participants"][p.id] = {
            "installed": True,
            "command": inst.command,
            "env": inst.env,
            "version": inst.version,
            "cli_version": inst.cli_version,
            "provenance": inst.provenance,
            "runtime": inst.runtime,
            "notes": inst.notes,
        }
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


def load_installed(participants: list[Participant], dest: Path) -> tuple[dict[str, Installed], dict[str, str]]:
    """Read the manifest: what is installed, and why the rest is missing."""
    path = dest / "manifest.json"
    entries = {}
    if path.exists():
        entries = json.loads(path.read_text(encoding="utf-8")).get("participants", {})
    installed: dict[str, Installed] = {}
    missing: dict[str, str] = {}
    for p in participants:
        e = entries.get(p.id)
        if not e:
            missing[p.id] = f"not in {path.name} (run `python -m compat install`)"
        elif not e.get("installed"):
            missing[p.id] = e.get("error", "installation failed")
        else:
            installed[p.id] = Installed(
                participant=p, command=e["command"], env=e.get("env", {}), version=e.get("version", ""),
                cli_version=e.get("cli_version", ""), provenance=e.get("provenance", ""),
                runtime=e.get("runtime", ""), notes=e.get("notes", []),
            )
    return installed, missing
