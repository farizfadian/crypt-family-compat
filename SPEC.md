# Crypt family wire format

The one copy of the family's formats. **GoCrypt is the reference**: where a member disagrees with
GoCrypt, the member is wrong.

Checked on 2026-12-08 against GoCrypt's source at tag `v1.0.0` (`52d35d2`): `gocrypt.go`,
`jasypt_compat.go` and `cmd/gocrypt-cli/main.go`. GoCrypt's `main` (`9a56987` that day) differs from
`v1.0.0` in those files only in comments (`git diff v1.0.0 HEAD`, comment lines excluded, is empty).
GoCrypt `v1.0.1` (`cba66e8`, released 2026-12-10) is the same: in `gocrypt.go` and `jasypt_compat.go`
only comments changed, and in the CLI only the version string and the `--jasypt-strong` help text
(`git diff v1.0.0 v1.0.1`, read 2026-12-10).
Section 7 lists what was run to confirm the behaviour described here, with versions and dates.

## 1. Common rules

- **Text is UTF-8.** The password and the plaintext are the UTF-8 bytes of the string as given:
  no Unicode normalization, no trimming. (GoCrypt converts a Go `string` to `[]byte`.)
- **Output is standard base64** (RFC 4648, `+` and `/`) **with padding**. GoCrypt decodes with
  `base64.StdEncoding`: padding is required, and `\r` and `\n` inside the text are ignored.
- **The wrapper** is `ENC(` + base64 + `)`.
- **The mode is not recorded.** Nothing in a value says which of the three formats made it; writer
  and reader must use the same mode.
- **Errors** (GoCrypt's messages, which several members copy): an empty password is
  `password cannot be empty`; an empty plaintext or ciphertext is `value cannot be empty`.

## 2. Default mode: AES-256-GCM

GoCrypt `NewEncryptor`, no CLI flag. Family-internal: Java Jasypt has no such mode.

| Parameter | Value |
|---|---|
| Key derivation | PBKDF2-HMAC-SHA256 (GoCrypt implements RFC 2898 itself) |
| Iterations | 10000 (`WithIterations`) |
| Salt | 16 random bytes (`WithSaltSize`) |
| Key | 32 bytes, AES-256 (`WithKeySize`: 16 gives AES-128, 24 gives AES-192) |
| Nonce | 12 random bytes (Go's `cipher.NewGCM` standard nonce size) |
| Cipher | AES-GCM, 16-byte tag appended to the ciphertext, no additional data |
| **Value** | `base64( salt ‖ nonce ‖ ciphertext ‖ tag )` |

Decryption: the salt is the first `salt size` bytes; fewer than `salt size + 12` bytes, or a tag that
does not verify, is `decryption failed` with no further detail.

## 3. `--jasypt`: PBEWithMD5AndDES

GoCrypt `NewJasyptEncryptor`. The one mode Java Jasypt reads and writes too.

| Parameter | Value |
|---|---|
| Key derivation | PBKDF1 with MD5: `h = MD5(password ‖ salt)`, then `h = MD5(h)` until MD5 has run `iterations` times in total |
| Iterations | 1000 (`WithJasyptIterations`) |
| Salt | 8 random bytes |
| Key and IV | `h[0..8]` is the DES key, `h[8..16]` the IV |
| Cipher | DES-CBC with PKCS#5 padding (block 8) |
| **Value** | `base64( salt ‖ ciphertext )` |

Decryption: fewer than 16 bytes, or a ciphertext that is not a multiple of 8 bytes, is
`invalid jasypt encrypted data`; bad padding is `decryption failed`. DES-CBC has no integrity check,
so a wrong password usually gives `decryption failed` and occasionally garbage.

## 4. `--jasypt-strong`: the family's "PBEWithHmacSHA256AndAES_256"

GoCrypt `NewJasyptStrongEncryptor`. Named after a Jasypt algorithm but **not** Jasypt's layout.

| Parameter | Value |
|---|---|
| Key derivation | PBKDF2-HMAC-SHA256, **48 bytes** |
| Iterations | 1000 (`WithStrongIterations`) |
| Salt | 16 random bytes (`WithStrongSaltSize`) |
| Key and IV | `derived[0..32]` is the AES-256 key, `derived[32..48]` the IV |
| Cipher | AES-256-CBC with PKCS#7 padding (block 16) |
| **Value** | `base64( salt ‖ ciphertext )` |

Decryption: fewer than `salt size + 16` bytes, or a ciphertext that is not a multiple of 16 bytes,
is `invalid jasypt encrypted data`; bad padding is `decryption failed`. No integrity check.

**Real Jasypt** (`PBEWITHHMACSHA256ANDAES_256` with `RandomIvGenerator`) writes
`base64( salt ‖ random IV ‖ ciphertext )`: same key derivation, but a random IV stored after the
salt instead of a derived one. Neither side reads the other's values (confirmed by every matrix
run, section 7). Moving the family to Jasypt's layout would be a coordinated change in all six
libraries.

## 5. Shared helpers

As GoCrypt implements them; members port the same semantics.

| Helper | Behaviour |
|---|---|
| `IsEncrypted(v)` | after trimming whitespace, `v` starts with `ENC(` and ends with `)` |
| `DecryptPrefixed(v)` | trims whitespace, requires the wrapper (`invalid encrypted format, expected ENC(...)`), decrypts the inside |
| `DecryptAllInString(s)` | replaces every match of `ENC\(([^)]+)\)` with its plaintext; a match that fails is kept as it was, every match is tried, and the last error is returned |
| `DecryptMap(m)` | decrypts every value for which `IsEncrypted` holds, copies the others; the first failure aborts with `failed to decrypt key <key>: <cause>` (Go's map order makes "first" arbitrary) |

Edges found by reading GoCrypt v1.0.0's code, reachable only with a wrong password or damaged data
(members' notes record where they differ; not exercised by the matrix):

- GoCrypt's PKCS#5/#7 check accepts a final pad byte of 0 and returns the data unchanged; JavaCrypt
  rejects it.
- GoCrypt does not check that a decrypted plaintext is valid UTF-8; RustCrypt and JavaCrypt reject
  one that is not.

## 6. The command line

What the matrix talks to. The layout is `gocrypt-cli` v1.0.0's, read from its source. The matrix
uses `encrypt`, `decrypt`, `encrypt-file` and `decrypt-file` with `-p`, `-v`, `-i`, `-o` and the
mode flags on all six CLIs, with one `KEY=VALUE` line per file. The finer points below
(`--no-prefix`, quote trimming, comment lines, values already encrypted, bare base64 given to
`decrypt`) are GoCrypt's; the matrix does not exercise them on the other five.

```
<cli> encrypt      -p <password> -v <value> [--no-prefix] [--jasypt | --jasypt-strong]
<cli> decrypt      -p <password> -v <value>               [--jasypt | --jasypt-strong]
<cli> encrypt-file -p <password> -i <in> [-o <out>|-]     [--jasypt | --jasypt-strong]
<cli> decrypt-file -p <password> -i <in> [-o <out>|-]     [--jasypt | --jasypt-strong]
```

- `encrypt` prints the `ENC(...)` value and a newline; `decrypt` prints the plaintext and a newline
  (PyCrypt writes `\r\n` on Windows). `decrypt` accepts a wrapped value or bare base64. Errors go
  to stderr with exit code 1: on 2026-12-08 (Windows) all six CLIs, given a wrong password, printed
  nothing on stdout and exited 1.
- Without `-p` the password comes from an environment variable. The matrix's probes passed a
  non-ASCII password through each of these on 2026-12-08, and each worked:

  | CLI | Variable |
  |---|---|
  | `gocrypt-cli` | `GOCRYPT_PASSWORD` |
  | `rustcrypt` | `RUSTCRYPT_PASSWORD` |
  | `nodecrypt` | `NODECRYPT_PASSWORD` |
  | `pycrypt` | `PYCRYPT_PASSWORD` |
  | `phpcrypt` | `PHPCRYPT_PASSWORD` |
  | `java -jar javacrypt-1.0.0.jar` | `JAVACRYPT_PASSWORD` |

- `encrypt-file` reads `KEY=VALUE` lines. A line that contains `=` and does not start with `#`
  (after trimming) is split at the first `=`; quote characters `"` and `'` (not spaces) are trimmed
  from both ends of the value; a value that is empty or already `ENC(...)` is copied, any other is
  replaced by its `ENC(...)`. Other lines are copied.
- `decrypt-file` runs `DecryptAllInString` on every line. A value it cannot decrypt stays as it was
  and the exit code is still 0.
- `-o` omitted or `-` writes to stdout.

**Java Jasypt's CLI** (`org.jasypt.intf.cli.JasyptPBEStringEncryptionCLI` and
`...DecryptionCLI`, 1.9.3) takes `input=<value> password=<pw> algorithm=<alg> verbose=false`, splits
each argument at its first `=` (so `=` inside a value survives), never writes or reads the `ENC(...)`
wrapper, and exits 0 even after an error: with a wrong password it printed nothing on stdout and
`ERROR: Operation not possible (Bad input or parameters)` on stderr (observed 2026-12-08, JDK 25.0.2
on Windows). Only its output counts.

## 7. What was run to confirm this

Each line names what was run, with which versions, on which date (UTC+7; the reports' timestamps
are UTC). Participants on every matrix line: GoCrypt 1.0.0, RustCrypt 1.0.0, NodeCrypt 1.0.1,
PyCrypt 1.0.1, PHPCrypt 1.0.1 and JavaCrypt 1.0.0 from their releases, and Java Jasypt 1.9.3 from
Maven Central (pins in `participants.json`). The table records the 2026-12-08 runs. On 2026-12-10
both were repeated in the same environments with every participant at its current release (GoCrypt
1.0.1, RustCrypt 1.0.1, NodeCrypt 1.0.1, PyCrypt 1.0.2, PHPCrypt 1.0.1, JavaCrypt 1.0.0, Jasypt
1.9.3): [CI run 48413764586](https://github.com/farizfadian/crypt-family-compat/actions/runs/48413764586),
commit `9b55700`, and by hand on Windows. Every count below came out the same.

- **Linux**: [CI run 47924972676](https://github.com/farizfadian/crypt-family-compat/actions/runs/47924972676),
  2026-12-08, commit `4c6b42b`, `--strict`: Linux x86_64, `C.UTF-8`, Python 3.14.4, OpenJDK 25.0.5.1
  (Temurin), Node 24.22.3, PHP 8.5.4, Go 1.26.11. The authoritative run.
- **Windows**: by hand, 2026-12-08, Windows 11: Python 3.14.10, JDK 25.0.2 (GraalVM), Node 24.13.0,
  PHP 8.5.12, Go 1.26.10.

| Fact | Linux | Windows |
|---|---|---|
| All six members read each other in all three modes, both directions, with ASCII, punctuation, 200-character, non-ASCII and `0` plaintexts, under an ASCII and a non-ASCII password | ✅ every family cell PASS (1470 cells: 1220 PASS, 0 FAIL, 0 SKIP, 250 EXPECTED-NO), all through plain arguments | ✅ every family cell PASS (0 FAIL). JavaCrypt's non-ASCII cells went through `JAVACRYPT_PASSWORD` and the file commands, because Windows passes Java arguments through the ANSI code page |
| Java Jasypt 1.9.3 reads `--jasypt` values from every member and every member reads Jasypt's | ✅ including the non-ASCII password (Jasypt on JDK 25) and the non-ASCII plaintext | ✅ for what could be given to Jasypt; its non-ASCII cells were skipped (no way around the code page) |
| Jasypt has no default mode, and its strong mode and the family's do not read each other | ✅ the 120 strong-mode cells between Jasypt and the family were run, both directions, and none returned the plaintext | ✅ 54 such cells, same result |
| An `ENC(...)` value does not record its mode | ✅ self-test: each of the 242 decryptions that pass in the writer's mode failed when the reader used another mode | ✅ same, 235 decryptions |
| The self-test's wrong password is caught | ✅ 0 PASS, 244 FAIL, exit 1 | ✅ 0 PASS, 236 FAIL, exit 1 |
| The golden vectors' fixed values reproduce with GoCrypt v1.0.0 | ✅ 17 + 20 + 6 fixed values exactly | ✅ same |

Also checked on 2026-12-08: the JavaCrypt 1.0.0 jar on Maven Central is the jar of the GitHub
release (both sha256 `6e6a565c4ed996e9…`).

Not re-run here: the November 2026 defects of PyCrypt 1.0.0 and PHPCrypt 1.0.0 (those versions are
not participants), parameters other than the defaults (see README, "What the matrix does not
cover"), and Java runtimes other than 25.

---

<p align="center"><b>An idea from <a href="https://github.com/farizfadian">Fariz</a> and made with love by <a href="https://claude.ai">Claude AI</a></b></p>
