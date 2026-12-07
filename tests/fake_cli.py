"""A fake participant for the runner's own tests.

It speaks the family CLI layout (encrypt, decrypt, encrypt-file, decrypt-file,
version) or, when the first argument is ``Enc``/``Dec``, the layout of Java
Jasypt's CLI. Its "encryption" is base64 of JSON, so the tests can reason about
it, and it refuses a wrong password, a wrong mode or a foreign format.

Behaviour is set through the environment:

FAKE_FORMATS   e.g. "jasypt-strong=other": the format written per mode
               (default: family in every mode)
FAKE_FLAW      comma-separated: trailing-space, exit1-on-decrypt,
               exit1-after-output, lossy-args, lossy-stdout, ignore-password,
               ignore-mode, read-other-format
FAKE_PASSWORD  the password when -p is not given
"""

import base64
import json
import os
import re
import sys

MODES = {"--jasypt": "jasypt", "--jasypt-strong": "jasypt-strong"}
FLAWS = set(filter(None, os.environ.get("FAKE_FLAW", "").split(",")))


def formats():
    out = {"default": "family", "jasypt": "family", "jasypt-strong": "family"}
    for item in filter(None, os.environ.get("FAKE_FORMATS", "").split(",")):
        mode, _, fmt = item.partition("=")
        out[mode] = fmt
    return out


def lossy(text):
    return "".join(c if ord(c) < 128 else "?" for c in text) if "lossy-args" in FLAWS else text


def seal(mode, password, value):
    payload = json.dumps([formats()[mode], mode, password, value], ensure_ascii=False)
    return base64.b64encode(payload.encode("utf-8")).decode("ascii")


def open_(mode, password, inner):
    try:
        fmt, m, pw, value = json.loads(base64.b64decode(inner, validate=True).decode("utf-8"))
    except Exception:
        raise ValueError("invalid encrypted data")
    if fmt != formats()[mode] and "read-other-format" not in FLAWS:
        raise ValueError("decryption failed (format)")
    if m != mode and "ignore-mode" not in FLAWS:
        raise ValueError("decryption failed (mode)")
    if pw != password and "ignore-password" not in FLAWS:
        raise ValueError("decryption failed (password)")
    return value


def unwrap(value):
    value = value.strip()
    if value.startswith("ENC(") and value.endswith(")"):
        return value[4:-1]
    return value


def out(text, stream=None):
    stream = stream or sys.stdout.buffer
    if "lossy-stdout" in FLAWS:
        data = (text + "\n").encode("cp1252", errors="replace")
    else:
        data = (text + "\n").encode("utf-8")
    stream.write(data)
    stream.flush()


def fail(message):
    sys.stderr.write("Error: " + message + "\n")
    sys.exit(1)


def jasypt_style(argv):
    params = dict(a.split("=", 1) for a in argv[1:])
    mode = "jasypt-strong" if "AES" in params.get("algorithm", "").upper() else "jasypt"
    try:
        if argv[0] == "Enc":
            result = seal(mode, lossy(params["password"]), lossy(params["input"]))
        else:
            result = open_(mode, lossy(params["password"]), params["input"])
    except Exception as exc:
        # Like the real Jasypt CLI: an error message, and exit code 0.
        sys.stdout.buffer.write(b"\n----ERROR-----------------------\n\n" + str(exc).encode() + b"\n")
        return 0
    out(result)
    return 0


def main(argv):
    if argv and argv[0] in ("Enc", "Dec"):
        return jasypt_style(argv)
    if not argv:
        fail("no command")
    command, rest = argv[0], argv[1:]
    if command == "version":
        print("fake 9.9.9")
        return 0
    opts, mode, i = {}, "default", 0
    while i < len(rest):
        a = rest[i]
        if a in MODES:
            mode = MODES[a]
        elif a == "--no-prefix":
            opts["no_prefix"] = True
        elif a in ("-p", "-v", "-i", "-o"):
            opts[a] = rest[i + 1]
            i += 1
        else:
            fail("unknown option " + a)
        i += 1
    password = lossy(opts["-p"]) if "-p" in opts else os.environ.get("FAKE_PASSWORD", "")
    if not password:
        fail("password is required")

    if command == "encrypt":
        out("ENC(" + seal(mode, password, lossy(opts["-v"])) + ")")
        return 0
    if command == "decrypt":
        if "exit1-on-decrypt" in FLAWS:
            fail("simulated failure")
        try:
            value = open_(mode, password, unwrap(opts["-v"]))
        except ValueError as exc:
            fail(str(exc))
        out(value + (" " if "trailing-space" in FLAWS else ""))
        # The right text, and yet the process reports failure.
        return 1 if "exit1-after-output" in FLAWS else 0
    if command in ("encrypt-file", "decrypt-file"):
        with open(opts["-i"], encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        result = []
        for line in lines:
            if command == "encrypt-file" and "=" in line and not line.strip().startswith("#"):
                key, value = line.split("=", 1)
                value = value.strip("\"'")
                result.append(f"{key}=ENC({seal(mode, password, value)})" if not value.startswith("ENC(") else line)
            elif command == "decrypt-file":
                def repl(m):
                    try:
                        return open_(mode, password, m.group(1))
                    except ValueError:
                        return m.group(0)
                result.append(re.sub(r"ENC\(([^)]+)\)", repl, line))
            else:
                result.append(line)
        with open(opts["-o"], "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(result) + "\n")
        return 0
    fail("unknown command " + command)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
