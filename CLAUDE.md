# CLAUDE.md - Complete Development Context for crypt-family-compat

> **IMPORTANT**: This file contains the context a Claude session needs to work on this repository.
> If you're a new Claude session, READ THIS FILE FIRST.

---

## 🎯 Project Summary (TL;DR)

```
Owner       : Fariz Fadian (github.com/farizfadian)
Repository  : github.com/farizfadian/crypt-family-compat (public)
Purpose     : prove, continuously, that the six crypt family members read each other's ENC(...) values
Language    : Python 3.10+, standard library only (the runner); Go (vector generators)
License     : MIT
Published   : nothing. No package, no tag, no release
Created     : December 2026
```

Members: GoCrypt (reference), RustCrypt, NodeCrypt, PyCrypt, PHPCrypt, JavaCrypt. Java Jasypt 1.9.3
takes part as an outside reference for the one mode it reads (`--jasypt`).

This repository holds three things:

1. the **matrix runner** (`compat/`, `participants.json`) and its CI (`.github/workflows/matrix.yml`);
2. **SPEC.md**, the one copy of the wire formats;
3. **vectors/**, the origin copies of the GoCrypt golden vectors and their Go generators.

---

## 💻 Commands

```bash
python -m compat install                 # participants into .participants/ (pins checked), writes manifest.json
python -m compat selftest                # control run clean, wrong password and mismatched modes must FAIL
python -m compat run --markdown results/matrix.md --json results/matrix.json
python -m compat run --strict            # what CI runs: SKIP, missing participant or transport fallback = failure
python -m compat run --only gocrypt,javacrypt --modes jasypt --plaintexts non-ascii --passwords ascii
python -m compat install --source javacrypt=git@main     # any member from a git ref (release is the default)
python -m compat list
python -m unittest discover -s tests -v  # runner tests with a fake participant, no real CLIs needed

# Golden vectors: regenerate into a temp dir, compare the fixed values (never overwrite the fixtures)
cd vectors/gen-vectors && go run . -set unicode -out /tmp/u.json && cd ../..
python vectors/check_fixed.py vectors/gocrypt_vectors_unicode.json /tmp/u.json
```

On Windows set `PYTHONIOENCODING=utf-8` when a shell captures Python's output; the runner itself
reconfigures its console to UTF-8.

---

## 📁 Structure

```
compat/
  __main__.py      CLI: install | run | selftest | list
  data.py          participants.json model; MODES, MODE_FLAGS, FAMILY
  inputs.py        plaintexts and passwords (escapes; checked NFC at import)
  install.py       source kinds: github-asset, url, npm, pypi, composer, git, command; manifest.json
  invoke.py        process execution in bytes; family and jasypt-cli adapters; transports
  matrix.py        probes, planning, cells, attribution, strict violations
  report.py        Markdown (job summary), JSON, console
  selftest.py      control + two sabotaged runs
participants.json  participants as data, with pins
tests/             test_matrix.py + fake_cli.py (configurable flaws)
vectors/           3 fixtures, gen-vectors/, gen-keysize-vectors/, check_fixed.py, README.md
SPEC.md, README.md, LICENSE
```

---

## 🧭 How the runner decides (do not weaken any of these)

1. **Bytes, not text.** PASS = exit code 0 and stdout, minus exactly one `\n` or `\r\n`, equal to the
   plaintext's UTF-8 bytes. No `strip()`, no lenient decoding. Tests mutate this and must fail.
2. **Four statuses only**: PASS, FAIL, SKIP (with reason), EXPECTED-NO (with reason). A missing
   participant is a SKIP in every cell it touches, never an absence.
3. **EXPECTED-NO is run when it can be.** A pair whose `format`s differ in a mode is run; it is
   EXPECTED-NO only if the plaintext does not come back. If it does, the cell is FAIL
   ("documentation"). `format: null` (Jasypt's default mode) is EXPECTED-NO without running.
4. **Transports.** Before the cells, `probe_transport` checks each family CLI through two channels
   (args vs env password + file values; stdout vs file output). Where arguments or output lose
   non-ASCII text, those cells go through env + files and are marked `fallback`. A CLI with no
   alternative (Jasypt) gets a SKIP with the declared reason (`argv_lossy` in participants.json).
5. **Attribution** of a FAIL: `format`, `encoding` (bytes explained by a code page), `environment`
   (DES refused), `documentation`, `encryptor`. Never report an encoding problem as an
   incompatibility, and never hide an incompatibility as an encoding problem.
6. **`--strict`** (CI): any SKIP, missing participant, transport fallback or failing DES probe fails
   the run. Linux with a UTF-8 locale is the authoritative environment.
7. **The self-test** must keep passing: a clean control run, then wrong-password and mismatched-modes
   runs with zero PASS, at least one FAIL, exit 1.

---

## 🚨 Rules

- **GoCrypt is the reference.** A member that disagrees with GoCrypt is the one that is wrong.
- **Never fix a member from here** and never edit a member repository. Each has its own Claude
  session. Write a short, self-contained report for Fariz to forward: member and version, mode,
  direction, the exact commands (the FAIL section of the report has them), expected and actual
  output (the JSON report has both in hex).
- **Keep a failing cell failing.** Never declare a format "expected no" to make a run green.
- **Verify, then claim.** Every statement in SPEC.md and README.md names what was run, with which
  versions, on which date. If something was not run, say so.
- **Nothing private in committed files**: no name of any private downstream project, no absolute
  local paths, no mention of the maintainer's private folders. Reports replace the install
  directory with `$PARTICIPANTS` and the home directory with `~`. Grep before every commit.
  One-off local briefing files are listed in `.git/info/exclude`; never commit them.
- Pushing commits to `main` is fine. There is nothing to tag or release.

---

## 🔄 When a member releases a new version

1. Take the pin from the release itself: the asset's line in its `checksums.txt`, npm's
   `dist.integrity`, PyPI's wheel sha256, Packagist's source reference, Maven Central's jar.
2. Update `participants.json` (version, tag, pin; the git source's `ref` too).
3. `python -m compat install --strict && python -m compat selftest && python -m compat run`.
4. Push; record the CI result with versions and date in README (Results) and SPEC (section 7).

---

## 🧰 Environment notes (Fariz's Windows laptop, 2026-12-08)

- Python 3.14, Go 1.26, Node 24, PHP 8.5 (scoop), JDK 25 (GraalVM), Maven 3.9, Rust, Docker
  Desktop. No other JDK.
- JavaCrypt's arguments lose non-ASCII text on Windows (the JVM uses the ANSI code page): the probe
  reports `args lossy` and the runner routes those cells through `JAVACRYPT_PASSWORD` and the file
  commands. Jasypt's non-ASCII cells are SKIP there. On Linux CI both take plain arguments and
  every one of those cells ran (2026-12-08).
- Every `java` command in participants.json carries `-XX:-UsePerfData -Xlog:disable
  -Xlog:all=warning:stderr`. The JVM's unified logging writes to **stdout** by default; in CI run
  48403239346 (2026-12-10) a JVM warning about a locked `hsperfdata` file landed in JavaCrypt's
  output and failed 7 cells. Do not remove the flags: they move JVM messages, never the CLI's own
  output, so the byte comparison stays exact.
- PHP's DES needs `OPENSSL_CONF` and, on Windows, `OPENSSL_MODULES` pointing at PHP's `extras/ssl`;
  the installer sets both for PHPCrypt.
- `PYTHONIOENCODING=utf-8` is set for PyCrypt (participants.json), else Python cannot print an emoji
  to a pipe on Windows.
- In Claude Code's auto mode, the permission classifier refused to run a freshly downloaded jar
  until Fariz approved running the matrix locally (2026-12-08). Ask him before the first local run
  in a new session.

---

## 📊 Status

Dates are UTC+7 (the reports' timestamps are UTC).

| Date | Run | Result |
|---|---|---|
| 2026-12-10 | CI run 48413764586, Linux, `--strict` (commit `9b55700`): all current releases, GoCrypt 1.0.1, RustCrypt 1.0.1, NodeCrypt 1.0.1, PyCrypt 1.0.2, PHPCrypt 1.0.1, JavaCrypt 1.0.0, Jasypt 1.9.3 | 1470 cells: 1220 PASS, 0 FAIL, 0 SKIP, 250 EXPECTED-NO, no fallback; self-test passed |
| 2026-12-10 | local, Windows 11, same pins | 1470 cells: 1142 PASS, 0 FAIL, 144 SKIP, 184 EXPECTED-NO; self-test passed |
| 2026-12-10 | CI run 48402583911, Linux, `--strict` (commit `ebfa4f4`, RustCrypt 1.0.1) | 1470 cells: 1220 PASS, 0 FAIL, 0 SKIP, 250 EXPECTED-NO, no fallback; self-test passed |
| 2026-12-10 | local, Windows 11 (RustCrypt 1.0.1) | 1470 cells: 1142 PASS, 0 FAIL, 144 SKIP, 184 EXPECTED-NO; self-test passed |
| 2026-12-08 | CI run 47924972676, Linux, `--strict` (commit `4c6b42b`) | 1470 cells: 1220 PASS, 0 FAIL, 0 SKIP, 250 EXPECTED-NO, no fallback; self-test passed |
| 2026-12-08 | local, Windows 11 | 1470 cells: 1142 PASS, 0 FAIL, 144 SKIP (Jasypt non-ASCII on Windows), 184 EXPECTED-NO; self-test passed |

Expected counts for a clean strict run with the current inputs: 1220 / 0 / 0 / 250. Any other split
means cells were skipped or reclassified: look before recording it.

Known gaps (README, "What the matrix does not cover"): default parameters only (the CLIs expose no
iterations, salt size or key size; a `driver` participant style is proposed, not built), CLIs only,
one runtime version per run, Linux only in CI.

---

<p align="center"><b>An idea from <a href="https://github.com/farizfadian">Fariz</a> and made with love by <a href="https://claude.ai">Claude AI</a></b></p>
