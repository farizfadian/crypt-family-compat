# crypt-family-compat

[![Matrix](https://github.com/farizfadian/crypt-family-compat/actions/workflows/matrix.yml/badge.svg)](https://github.com/farizfadian/crypt-family-compat/actions/workflows/matrix.yml)

Six libraries promise to read each other's `ENC(...)` values:
[GoCrypt](https://github.com/farizfadian/gocrypt) (the reference),
[RustCrypt](https://github.com/farizfadian/rustcrypt),
[NodeCrypt](https://github.com/farizfadian/nodecrypt),
[PyCrypt](https://github.com/farizfadian/pycrypt),
[PHPCrypt](https://github.com/farizfadian/phpcrypt) and
[JavaCrypt](https://github.com/farizfadian/javacrypt).
This repository proves that promise, continuously, and holds the facts every member is measured
against:

1. **the compatibility matrix**: every member encrypts, every member decrypts, in all three modes,
   with real Java Jasypt 1.9.3 as an outside reference. It runs in CI on every push, every week and
   on demand;
2. **[SPEC.md](SPEC.md)**: the wire formats, one copy instead of six;
3. **[vectors/](vectors/)**: the golden vectors produced by GoCrypt v1.0.0, and their generators.

Nothing is published from here: no package, no release.

## Why it exists

In November 2026 the members were run against each other for the first time. Each library's own
tests had been green the whole time, and still, as the members' own changelogs record:

- PyCrypt 1.0.0's default mode was unreadable by every other member (a 16-byte GCM nonce instead of
  12). Fixed in PyCrypt 1.0.1. Since 2026-12-10, 1.0.0 is yanked on PyPI: pip no longer picks it
  unless it is pinned exactly, and then it shows the reason.
- PHPCrypt 1.0.0 with a key size of 16 or 24 did not match GoCrypt, and it treated the string `"0"`
  as empty. Fixed in PHPCrypt 1.0.1.
- GoCrypt, NodeCrypt, PyCrypt and PHPCrypt documented their strong mode as readable by Java Jasypt,
  and their changelogs record the correction. It is not readable, in either direction; this matrix
  confirms that on every run (the strong-mode cells against Jasypt are run and must come back
  unreadable).

A library agreeing with itself proves nothing, and a harness that cannot fail proves nothing
either. So the matrix compares bytes, and a self-test runs it with a wrong password and with
mismatched modes before any result is trusted.

## Results

The badge above is the authoritative result: Linux, `LANG=C.UTF-8`, every participant installed
from its release. Each run writes the full table to its job summary and keeps the JSON report as an
artifact.

Runs recorded here, every participant from its release. NodeCrypt 1.0.1, PHPCrypt 1.0.1,
JavaCrypt 1.0.0 and Jasypt 1.9.3 took part in all of them; the other versions are in each row. Dates
are UTC+7; the reports' timestamps are UTC.

| Date | Where | GoCrypt / RustCrypt / PyCrypt | Result |
|---|---|---|---|
| 2026-12-10 | [CI run 48413764586](https://github.com/farizfadian/crypt-family-compat/actions/runs/48413764586) (commit `9b55700`), `--strict`: Linux x86_64, `C.UTF-8`, Python 3.14.4, OpenJDK 25.0.5.1 (Temurin), Node 24.22.3, PHP 8.5.4 | **1.0.1 / 1.0.1 / 1.0.2**, the current releases | 1470 cells: **1220 PASS, 0 FAIL, 0 SKIP**, 250 EXPECTED-NO, no transport fallback. Self-test passed |
| 2026-12-10 | Windows 11 by hand: Python 3.14.10, JDK 25.0.2 (GraalVM), Node 24.13.0, PHP 8.5.12 | 1.0.1 / 1.0.1 / 1.0.2 | 1470 cells: 1142 PASS, **0 FAIL**, 144 SKIP, 184 EXPECTED-NO. Self-test passed |
| 2026-12-10 | [CI run 48412747357](https://github.com/farizfadian/crypt-family-compat/actions/runs/48412747357) (commit `56bc4f0`), `--strict`, same Linux environment | 1.0.0 / 1.0.1 / 1.0.2 | 1470 cells: **1220 PASS, 0 FAIL, 0 SKIP**, 250 EXPECTED-NO, no transport fallback. Self-test passed |
| 2026-12-10 | [CI run 48402583911](https://github.com/farizfadian/crypt-family-compat/actions/runs/48402583911) (commit `ebfa4f4`), `--strict`, same Linux environment | 1.0.0 / 1.0.1 / 1.0.1 | 1470 cells: **1220 PASS, 0 FAIL, 0 SKIP**, 250 EXPECTED-NO, no transport fallback. Self-test passed |
| 2026-12-08 | [CI run 47924972676](https://github.com/farizfadian/crypt-family-compat/actions/runs/47924972676) (commit `4c6b42b`), `--strict`, same Linux environment | 1.0.0 / 1.0.0 / 1.0.1 | 1470 cells: **1220 PASS, 0 FAIL, 0 SKIP**, 250 EXPECTED-NO, no transport fallback. Self-test passed |
| 2026-12-08 | Windows 11 by hand, same runtimes | 1.0.0 / 1.0.0 / 1.0.1 | 1470 cells: 1142 PASS, **0 FAIL**, 144 SKIP, 184 EXPECTED-NO. Self-test passed |

Before RustCrypt 1.0.1 was tagged, [run 48397824788](https://github.com/farizfadian/crypt-family-compat/actions/runs/48397824788)
(dispatched with `sources: rustcrypt=git@main`) tested the commit that became the tag, `c2f9237`,
with the same result.

One run failed for a reason outside the formats:
[run 48403239346](https://github.com/farizfadian/crypt-family-compat/actions/runs/48403239346)
(2026-12-10, commit `3520b4e`) had 7 FAIL cells. The JVM printed a warning about a locked
`hsperfdata` file to stdout, ahead of one JavaCrypt `ENC(...)` value, and that value fed 7 cells.
Since then every `java` command runs with `-XX:-UsePerfData` and sends the JVM's own log to
stderr. The comparison is still exact.

On Windows the 144 SKIPs are Jasypt cells with non-ASCII text: the JVM receives command-line
arguments in the ANSI code page and the Jasypt CLI has no other input. JavaCrypt's arguments are
damaged the same way (the transport probe detects it), so its non-ASCII cells went through
`JAVACRYPT_PASSWORD` and the file commands instead. Neither is a wire-format question. In the Linux
run every cell went through plain arguments: the 144 cells skipped on Windows gave 78 PASS and 66
EXPECTED-NO (strong mode between Jasypt and the family), and those 144 are the only cells whose
status differs between the Linux and Windows runs.

## What the matrix runs

| Participant | Version | Installed from | Pin checked |
|---|---|---|---|
| GoCrypt (reference) | 1.0.1 | GitHub release `gocrypt-cli-<os>-<arch>` | sha256 |
| RustCrypt | 1.0.1 | GitHub release `rustcrypt-<os>-<arch>` | sha256 |
| NodeCrypt | 1.0.1 | npm `nodecrypt-jasypt` | tarball sha512 |
| PyCrypt | 1.0.2 | PyPI `pycrypt-jasypt` | wheel sha256 |
| PHPCrypt | 1.0.1 | Packagist `farizfadian/phpcrypt` | git commit |
| JavaCrypt | 1.0.0 | GitHub release `javacrypt-1.0.0.jar` (identical to Maven Central's) | sha256 |
| Java Jasypt | 1.9.3 | Maven Central `org.jasypt:jasypt` | sha256 |

Every member can also be built from a git ref instead (`--source javacrypt=git@main`); the report
then names the commit. The pins live in [participants.json](participants.json).

For each **mode** (default AES-256-GCM, `--jasypt`, `--jasypt-strong`), each **encrypting
participant**, each **plaintext** and each **password**, the value is encrypted once and then every
participant decrypts it:

- plaintexts: `hello`; punctuation with quotes, spaces, `=` and a backslash; 200 characters;
  non-ASCII text with an emoji; the single character `0`;
- passwords: one ASCII, one non-ASCII (already NFC, because Jasypt normalizes passwords and the
  family does not).

Every cell is one of:

| Status | Meaning |
|---|---|
| PASS | the decryption printed exactly the plaintext's UTF-8 bytes (one line terminator removed, nothing else forgiven) and exited 0 |
| FAIL | anything else where a PASS was expected, or a documented "no" that turned out to be a "yes". The run exits 1 |
| SKIP | not run, with the reason. A missing participant is a visible SKIP |
| EXPECTED-NO | the two sides write different formats by design (Jasypt has no AES-GCM mode; its strong mode puts a random IV after the salt). Where both sides can run, the cell is run anyway and must come back unreadable |

**Attributing failures.** A wrong result can come from the wire format or from how a CLI receives
arguments and prints output on a platform. Before the cells run, a probe checks every family CLI:
it encrypts with the password in `-p` and decrypts with the password in the environment variable
and the value in a file, and the other way round for output. Where arguments or output lose
non-ASCII text, those cells use the environment variable and `encrypt-file`/`decrypt-file`
instead, and the report says so. A FAIL carries an attribution: `format`, `encoding` (with the
code page that explains the bytes), `environment` (DES refused by the runtime) or `documentation`.
With `--strict` (as in CI) a SKIP, a missing participant or a transport fallback also fails the run.

## Running it locally

You need Python 3.10+, git, Node 18+ with npm, PHP 8.1+ with the openssl extension, Composer, and
JDK 25 (JavaCrypt runs on Java 8+, but Jasypt needs JDK 25 for a non-ASCII password). Building a
member from git also needs its toolchain (Go, Rust, Maven through the wrapper).

```bash
python -m compat install      # every participant into .participants/, pins checked
python -m compat selftest     # a wrong password and mismatched modes must FAIL
python -m compat run --markdown results/matrix.md --json results/matrix.json
```

Useful options:

```bash
python -m compat run --only gocrypt,javacrypt --modes jasypt --plaintexts non-ascii
python -m compat install --source javacrypt=git@main     # a member from a git ref
python -m compat install --source javacrypt=central      # JavaCrypt from Maven Central
python -m compat run --strict                            # what CI runs
python -m unittest discover -s tests -v                  # the runner's own tests
```

The runner enables what DES needs per participant: `NODE_OPTIONS=--openssl-legacy-provider` for
NodeCrypt, and a generated `OPENSSL_CONF` (plus `OPENSSL_MODULES` pointing at PHP's `extras/ssl` on
Windows) for PHPCrypt. A local Windows run is a convenience; Linux with a UTF-8 locale is the
environment whose results count.

## Adding a participant

1. Add an entry to [participants.json](participants.json):
   - `cli`: `"style": "family"` for the shared command layout
     (`encrypt -p <pw> -v <value> [--jasypt|--jasypt-strong]`, `decrypt`, `encrypt-file`,
     `decrypt-file`), the `password_env` it reads, and the arguments that print its version;
   - `modes`: omit for the family format in all three modes. A mode in another format needs a
     `format` name and a `why`; a mode it does not have is `"format": null` with a `why`;
   - `env` and `runtime` if it runs on an interpreter, `openssl_legacy` if it needs DES from OpenSSL;
   - `sources`: a `release` (with its pin) and a `git` source (with build steps). The installer
     knows `github-asset`, `url`, `npm`, `pypi`, `composer`, `git` and `command`; a new registry
     needs a new kind in [compat/install.py](compat/install.py).
2. Install and run it against the reference first:
   `python -m compat install --only gocrypt,<id>` and `python -m compat run --only gocrypt,<id>`.
3. Run the self-test and the runner's tests, then add the id to `test_participants_file_is_valid`.

## Golden vectors

[vectors/](vectors/) holds the origin copies of the family's GoCrypt-made fixtures; each member keeps
its own copy so its tests stay self-contained. See [vectors/README.md](vectors/README.md) for where
each came from and how CI proves that their fixed values still reproduce with GoCrypt v1.0.0.

## What the matrix does not cover

- **Parameters other than the defaults.** The CLIs expose no option for iterations, salt size or
  key size, so every cell uses the defaults (10000 iterations and a 32-byte key in the default mode,
  1000 iterations in the other two). PHPCrypt 1.0.0's key-size bug lived exactly there, and this
  matrix would not have caught it. The fixed values in `vectors/` do cover key sizes 16 and 24 and
  other iteration counts and salt sizes, but only for members whose own tests load them.
  **Proposal for a later step** (not built):
  a second participant style, `driver`. Each member ships a tiny program next to its tests that
  reads one JSON request per line (`mode`, `iterations`, `salt_size`, `key_size`, `password`,
  `value`) and answers with the result, calling its library API directly. The matrix would then
  add a parameter axis (key sizes 16, 24 and 32; non-default iterations and salt sizes) using the
  same cells, self-test and attribution. The fixed vectors in `vectors/` already give the
  expected bytes for several of those parameters.
- **Only the command lines.** Config loaders, `decrypt_map` and `decrypt_all_in_string` are tested by
  each member against GoCrypt's semantics, not here.
- **One runtime per run.** CI uses one version each of Python, Node, PHP and Java 25; the members'
  own CI cover their supported version ranges.
- **Linux only in CI.** Windows was run by hand (see Results); macOS is not run here.
- **Only the "0 FAIL" of the current versions.** The defects of PyCrypt 1.0.0 and PHPCrypt 1.0.0
  described above were not re-run here; those versions are not participants.
- **Jasypt only for `PBEWithMD5AndDES`** and, as an expected "no", its `PBEWITHHMACSHA256ANDAES_256`.

## Layout

```
compat/              the runner (Python, standard library only)
  install.py         sources: release assets, npm, PyPI, Packagist, Maven Central, git refs
  matrix.py          probes, cells, attribution
  selftest.py        the matrix must fail with a wrong password and mismatched modes
participants.json    who takes part, pinned
tests/               the runner's tests, with a fake participant
vectors/             golden vectors and their Go generators (origin copies)
SPEC.md              the wire formats, checked against GoCrypt v1.0.0
.github/workflows/   matrix.yml
```

## License

[MIT](LICENSE)

---

<p align="center"><b>An idea from <a href="https://github.com/farizfadian">Fariz</a> and made with love by <a href="https://claude.ai">Claude AI</a></b></p>
