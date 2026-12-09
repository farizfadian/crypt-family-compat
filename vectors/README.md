# Golden vectors

Values computed by GoCrypt v1.0.0, the family's reference implementation. This directory holds the
**origin copies**. Each member keeps its own copy so its tests stay self-contained; when a member
needs new vectors, they are generated here first and copied out.

| File | Password | Contents | Origin (copied 2026-12-08) |
|---|---|---|---|
| `gocrypt_vectors.json` | ASCII | 12 random-salt values (3 modes × 4 plaintexts) and 17 fixed values: PBKDF2 and PBKDF1 outputs, and fixed-salt values in all three modes, including AES-GCM with a 16-byte key | RustCrypt `tests/fixtures/`, generated 2026-09-07. JavaCrypt and PHPCrypt hold byte-identical copies |
| `gocrypt_vectors_unicode.json` | `pässwörd-🔐` (non-ASCII) | 21 random-salt values (3 modes × 7 plaintexts, several non-ASCII) and 20 fixed values | JavaCrypt `src/test/resources/`, generated 2026-11-19 |
| `gocrypt_keysize_vectors.json` | ASCII | AES-GCM with key sizes 16, 24 and 32 (1000 iterations): 6 random-salt values and 6 fixed values | PHPCrypt `tests/fixtures/`, generated 2026-11-19 |

sha256 of the files as committed (identical to the origin repositories' committed blobs):

```
dbfc22c1a5fec505b3786648bf252e46f3dc428bfec96bad42fd126572828537  gocrypt_vectors.json
d13b192e6792dbd8ed5f798d6596f2dc62c38b2c37c38d52fcb4667d17085ace  gocrypt_vectors_unicode.json
edb11114effc80c61389abc7b3b5fc39477f41d26db11daffedaa6da9ae1d98f  gocrypt_keysize_vectors.json
```

## Generators

- `gen-vectors/` writes both of the first two files (`-set ascii`, `-set unicode`). RustCrypt
  wrote it; JavaCrypt added the named sets. With `-set ascii` it is RustCrypt's original.
- `gen-keysize-vectors/` writes the third. PHPCrypt wrote it.

Both compile against the published module `github.com/farizfadian/gocrypt v1.0.0`, pinned by its
hash in `go.sum`. GoCrypt v1.0.1 (2026-12-10) changes no library code; on 2026-12-10 both
generators, rebuilt against v1.0.1 in a scratch copy, reproduced every fixed value and case list
exactly (Go 1.26.10, Windows). They stay pinned to v1.0.0, whose output the fixtures are. The
`gocrypt_commit` field inside a fixture is only a label the person running the
generator passed with `-commit`: `gocrypt_vectors.json` says `2599b0a`, a commit on top of the v1.0.0
tag (`52d35d2`) that changes only CI and documentation, not Go code.

## Proof that they still hold

Random-salt values change on every run; fixed values must not. CI (the `vectors` job) regenerates
all three files into a temporary directory and compares the password, every fixed value and the
list of cases with the committed ones:

```bash
cd vectors/gen-vectors && go run . -set ascii -out /tmp/ascii.json && cd ../..
python vectors/check_fixed.py vectors/gocrypt_vectors.json /tmp/ascii.json
```

Run on 2026-12-08 with Go 1.26.10 on Windows: all 17 + 20 + 6 fixed values and every case list
reproduced exactly. Changing one character of one fixed value makes the check fail (tried the same
day).

Never overwrite a committed fixture: members are pinned to this exact GoCrypt output.
