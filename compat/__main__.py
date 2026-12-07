"""python -m compat {install,run,selftest,list}"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import data, install, inputs, matrix, report, selftest

ROOT = Path(__file__).resolve().parent.parent


def _split(values: list[str] | None) -> list[str] | None:
    if not values:
        return None
    out: list[str] = []
    for v in values:
        out.extend(x for x in v.split(",") if x)
    return out


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--participants", default=str(ROOT / "participants.json"), help="participants file")
    p.add_argument("--dir", default=str(ROOT / ".participants"), help="install directory")
    p.add_argument("--only", action="append", help="participant ids (comma-separated, repeatable)")


def _hide(dest: Path) -> dict[str, str]:
    dest = dest.resolve()
    hide = {str(dest): "$PARTICIPANTS", dest.as_posix(): "$PARTICIPANTS"}
    home = Path.home()
    hide[str(home)] = "~"
    hide[home.as_posix()] = "~"
    return hide


def _write(path: str | None, text: str, append: bool = False) -> None:
    if not path:
        return
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a" if append else "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _console_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
        except (AttributeError, ValueError):
            pass


def main(argv: list[str] | None = None) -> int:
    _console_utf8()
    parser = argparse.ArgumentParser(prog="python -m compat", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_install = sub.add_parser("install", help="install the participants and write the manifest")
    _common(p_install)
    p_install.add_argument("--source", action="append", default=[], metavar="ID=SOURCE[@REF]",
                           help="take a participant from another source, e.g. javacrypt=git or javacrypt=git@main")
    p_install.add_argument("--strict", action="store_true", help="exit 1 if any participant could not be installed")

    p_run = sub.add_parser("run", help="run the matrix")
    _common(p_run)
    p_run.add_argument("--modes", action="append", help=f"modes ({', '.join(data.MODES)})")
    p_run.add_argument("--plaintexts", action="append", help="plaintext ids")
    p_run.add_argument("--passwords", action="append", help="password ids")
    p_run.add_argument("--jobs", type=int, default=matrix.default_jobs())
    p_run.add_argument("--strict", action="store_true",
                       help="also exit 1 when anything was skipped, missing, or needed the env/file transport")
    p_run.add_argument("--markdown", help="write the Markdown report here")
    p_run.add_argument("--summary", help="append the Markdown report here (e.g. $GITHUB_STEP_SUMMARY)")
    p_run.add_argument("--json", help="write the full JSON report here")
    p_run.add_argument("--sabotage", choices=matrix.SABOTAGES, help="deliberately break every decryption")

    p_self = sub.add_parser("selftest", help="prove the matrix reports FAIL for a wrong password and mismatched modes")
    _common(p_self)
    p_self.add_argument("--jobs", type=int, default=matrix.default_jobs())
    p_self.add_argument("--strict", action="store_true", help="a skipped cell also fails the self-test")
    p_self.add_argument("--summary", help="append the Markdown report here")

    p_list = sub.add_parser("list", help="show participants and inputs")
    _common(p_list)

    args = parser.parse_args(argv)
    participants = data.select(data.load(args.participants), _split(args.only))
    dest = Path(args.dir)

    if args.command == "list":
        for p in participants:
            modes = ", ".join(f"{m}={p.mode(m).format}" for m in data.MODES)
            print(f"{p.id:<10} {p.name:<12} source={p.source:<8} {modes}")
        for v in inputs.PLAINTEXTS:
            print(f"plaintext {v.id:<12} {v.text!r}")
        for v in inputs.PASSWORDS:
            print(f"password  {v.id:<12} {v.text!r}")
        return 0

    if args.command == "install":
        overrides = {}
        for item in args.source:
            pid, sep, spec = item.partition("=")
            if not sep:
                parser.error(f"--source needs ID=SOURCE, got {item!r}")
            overrides[pid] = spec
        manifest = install.install_all(participants, dest, overrides)
        failed = [pid for pid, e in manifest["participants"].items() if not e["installed"]]
        if failed:
            print(f"not installed: {', '.join(failed)}")
        return 1 if (failed and args.strict) else 0

    installed, missing = install.load_installed(participants, dest)
    hide = _hide(dest)

    if args.command == "selftest":
        code, text, _ = selftest.run(participants, installed, missing, args.jobs, hide, strict=args.strict)
        print(text)
        _write(args.summary, text, append=True)
        return code

    modes = _split(args.modes) or list(data.MODES)
    unknown = [m for m in modes if m not in data.MODES]
    if unknown:
        parser.error(f"unknown mode(s) {unknown}")
    result = matrix.run(
        participants, installed, missing, modes,
        inputs.select(inputs.PLAINTEXTS, _split(args.plaintexts)),
        inputs.select(inputs.PASSWORDS, _split(args.passwords)),
        args.jobs, sabotage=args.sabotage, hide_paths=hide,
    )
    md = report.markdown(result, args.strict)
    _write(args.markdown, md)
    _write(args.summary, md, append=True)
    _write(args.json, report.to_json(result, args.strict))
    print(report.console(result, args.strict))
    return result.exit_code(args.strict)


if __name__ == "__main__":
    sys.exit(main())
