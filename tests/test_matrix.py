"""Tests of the runner itself, with fake participants (tests/fake_cli.py).

They need nothing but Python: ``python -m unittest discover -s tests -v``.
Each flaw the fake can have must turn into the cell status the runner promises.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from compat import data, install, inputs, invoke, matrix, report, selftest  # noqa: E402
from compat.matrix import EXPECTED_NO, FAIL, PASS, SKIP  # noqa: E402

FAKE = (Path(__file__).resolve().parent / "fake_cli.py").as_posix()
ASCII = inputs.select(inputs.PLAINTEXTS, ["ascii"])
MIXED = inputs.select(inputs.PLAINTEXTS, ["ascii", "non-ascii"])
PW_ASCII = inputs.select(inputs.PASSWORDS, ["ascii"])
PW_BOTH = inputs.PASSWORDS
ALL_MODES = list(data.MODES)


def fake(pid, flaws="", formats="", modes=None, password_env="FAKE_PASSWORD", style="family", argv_lossy=None):
    cli = {"style": style, "version_args": ["version"]}
    if style == "family" and password_env:
        cli["password_env"] = password_env
    if style == "jasypt-cli":
        cli = {"style": style, "encrypt_class": "Enc", "decrypt_class": "Dec"}
    return {
        "id": pid,
        "name": pid.capitalize(),
        "cli": cli,
        "env": {"FAKE_FLAW": flaws, "FAKE_FORMATS": formats},
        "modes": modes or {},
        "argv_lossy": argv_lossy or {},
        "source": "release",
        "sources": {"release": {"kind": "command", "command": ["{python}", FAKE], "version": "9.9.9",
                                "label": "fake participant"}},
    }


class Harness:
    def __init__(self, entries, install_ids=None):
        self.tmp = tempfile.TemporaryDirectory(prefix="compat-test-")
        root = Path(self.tmp.name)
        pfile = root / "participants.json"
        pfile.write_text(json.dumps({"participants": entries}), encoding="utf-8")
        self.participants = data.load(pfile)
        self.dest = root / "installed"
        chosen = [p for p in self.participants if install_ids is None or p.id in install_ids]
        manifest = install.install_all(chosen, self.dest, {}, log=lambda *_: None)
        for pid, entry in manifest["participants"].items():
            assert entry["installed"], (pid, entry)
        self.installed, self.missing = install.load_installed(self.participants, self.dest)

    def run(self, plaintexts=ASCII, passwords=PW_ASCII, modes=None, sabotage=None):
        return matrix.run(self.participants, self.installed, self.missing, modes or ALL_MODES,
                          plaintexts, passwords, jobs=8, sabotage=sabotage, log=lambda *_: None)

    def close(self):
        self.tmp.cleanup()


def statuses(result, **match):
    return {c.status for c in result.cells if all(getattr(c, k) == v for k, v in match.items())}


class RunnerTest(unittest.TestCase):
    def harness(self, *entries, install_ids=None):
        h = Harness(list(entries), install_ids)
        self.addCleanup(h.close)
        return h

    def test_healthy_participants_pass_everything(self):
        h = self.harness(fake("alpha"), fake("beta"))
        result = h.run(plaintexts=MIXED, passwords=PW_BOTH)
        self.assertEqual(statuses(result), {PASS})
        self.assertEqual(len(result.cells), 3 * 2 * 2 * 2 * 2)
        self.assertEqual(result.exit_code(strict=True), 0)
        for p in result.participants:
            self.assertEqual(p["transport"]["args"], "intact")
            self.assertEqual(p["transport"]["stdout"], "intact")
            self.assertEqual(p["transport"]["des"], "works")
            self.assertEqual(p["version"], "9.9.9")

    def test_one_extra_character_is_a_failure(self):
        h = self.harness(fake("alpha"), fake("beta", flaws="trailing-space"))
        result = h.run()
        self.assertEqual(statuses(result, decryptor="beta"), {FAIL})
        self.assertEqual(statuses(result, decryptor="alpha"), {PASS})
        self.assertEqual(result.exit_code(strict=False), 1)
        cell = next(c for c in result.cells if c.decryptor == "beta")
        self.assertTrue(cell.attribution.startswith("format"), cell.attribution)
        self.assertEqual(cell.evidence["actual"], "hello ")

    def test_non_zero_exit_is_a_failure(self):
        h = self.harness(fake("alpha"), fake("beta", flaws="exit1-on-decrypt"))
        result = h.run(modes=["default"])
        self.assertEqual(statuses(result, decryptor="beta"), {FAIL})
        cell = next(c for c in result.cells if c.decryptor == "beta")
        self.assertIn("exit code 1", cell.reason)

    def test_right_text_with_non_zero_exit_is_still_a_failure(self):
        h = self.harness(fake("alpha"), fake("beta", flaws="exit1-after-output"))
        result = h.run(modes=["default"])
        self.assertEqual(statuses(result, decryptor="beta"), {FAIL})
        cell = next(c for c in result.cells if c.decryptor == "beta")
        self.assertEqual(cell.evidence["actual"], "hello")
        self.assertIn("exit code 1", cell.reason)

    def test_wrong_password_sabotage_fails_every_cell(self):
        h = self.harness(fake("alpha"), fake("beta"))
        result = h.run(sabotage="wrong-password")
        self.assertEqual(statuses(result), {FAIL})
        self.assertEqual(result.exit_code(strict=False), 1)

    def test_mismatched_modes_sabotage_fails_every_cell(self):
        h = self.harness(fake("alpha"), fake("beta"))
        result = h.run(sabotage="mismatched-modes")
        self.assertEqual(statuses(result), {FAIL})

    def test_selftest_passes_with_honest_participants(self):
        h = self.harness(fake("alpha"), fake("beta"))
        code, text, _ = selftest.run(h.participants, h.installed, h.missing, 8, {}, log=lambda *_: None)
        self.assertEqual(code, 0, text)

    def test_selftest_catches_a_participant_that_ignores_the_password(self):
        h = self.harness(fake("alpha"), fake("beta", flaws="ignore-password"))
        code, text, _ = selftest.run(h.participants, h.installed, h.missing, 8, {}, log=lambda *_: None)
        self.assertEqual(code, 1)
        self.assertIn("wrong-password", text)

    def test_selftest_catches_a_participant_that_ignores_the_mode(self):
        h = self.harness(fake("alpha", flaws="ignore-mode"), fake("beta", flaws="ignore-mode"))
        code, text, _ = selftest.run(h.participants, h.installed, h.missing, 8, {}, log=lambda *_: None)
        self.assertEqual(code, 1)
        self.assertIn("mismatched-modes", text)

    def test_missing_participant_is_a_visible_skip(self):
        h = self.harness(fake("alpha"), fake("beta"), fake("gamma"), install_ids={"alpha", "beta"})
        result = h.run(modes=["default"])
        self.assertEqual(statuses(result, decryptor="gamma"), {SKIP})
        self.assertEqual(statuses(result, encryptor="gamma"), {SKIP})
        self.assertIn("not installed", next(c for c in result.cells if c.decryptor == "gamma").reason)
        self.assertEqual(result.exit_code(strict=False), 0)
        self.assertEqual(result.exit_code(strict=True), 1)
        self.assertIn("not installed", report.markdown(result, strict=True))

    def test_lossy_arguments_are_detected_and_routed_around(self):
        h = self.harness(fake("alpha"), fake("beta", flaws="lossy-args"))
        result = h.run(plaintexts=MIXED, passwords=PW_BOTH, modes=["default"])
        beta = next(p for p in result.participants if p["id"] == "beta")
        self.assertEqual(beta["transport"]["args"], "lossy")
        self.assertEqual(beta["transport"]["stdout"], "intact")
        self.assertEqual(statuses(result), {PASS})
        self.assertTrue(any(c.fallback for c in result.cells))
        self.assertFalse(any(c.fallback for c in result.cells if c.plaintext == "ascii" and c.password == "ascii"))
        self.assertEqual(result.exit_code(strict=False), 0)
        self.assertEqual(result.exit_code(strict=True), 1)

    def test_lossy_output_is_detected_and_routed_around(self):
        h = self.harness(fake("alpha"), fake("beta", flaws="lossy-stdout"))
        result = h.run(plaintexts=MIXED, modes=["default"])
        beta = next(p for p in result.participants if p["id"] == "beta")
        self.assertEqual(beta["transport"]["args"], "intact")
        self.assertEqual(beta["transport"]["stdout"], "lossy")
        self.assertEqual(statuses(result), {PASS})

    def test_encoding_damage_without_an_alternative_is_attributed_to_encoding(self):
        h = self.harness(fake("alpha"), fake("beta", flaws="lossy-stdout", password_env=None))
        result = h.run(plaintexts=inputs.select(inputs.PLAINTEXTS, ["non-ascii"]), modes=["default"])
        cell = next(c for c in result.cells if c.decryptor == "beta")
        self.assertEqual(cell.status, FAIL)
        self.assertTrue(cell.attribution.startswith("encoding"), cell.attribution)

    def test_documented_incompatibility_is_run_and_confirmed(self):
        why = "writes another layout"
        h = self.harness(fake("alpha"),
                         fake("beta", formats="jasypt-strong=other",
                              modes={"jasypt-strong": {"format": "other", "why": why}}))
        result = h.run(modes=["jasypt-strong"])
        self.assertEqual(statuses(result, encryptor="alpha", decryptor="beta"), {EXPECTED_NO})
        self.assertEqual(statuses(result, encryptor="beta", decryptor="alpha"), {EXPECTED_NO})
        self.assertEqual(statuses(result, encryptor="beta", decryptor="beta"), {PASS})
        cell = next(c for c in result.cells if c.encryptor == "alpha" and c.decryptor == "beta")
        self.assertIn(why, cell.reason)
        self.assertIn("ran:", cell.reason)
        self.assertEqual(result.exit_code(strict=True), 0)

    def test_documented_incompatibility_that_is_not_one_fails(self):
        # Declared as another format, but the participant really writes the family one.
        h = self.harness(fake("alpha"), fake("beta", modes={"jasypt-strong": {"format": "other", "why": "claimed"}}))
        result = h.run(modes=["jasypt-strong"])
        self.assertEqual(statuses(result, encryptor="alpha", decryptor="beta"), {FAIL})
        cell = next(c for c in result.cells if c.encryptor == "alpha" and c.decryptor == "beta")
        self.assertTrue(cell.attribution.startswith("documentation"))

    def test_absent_mode_is_expected_no_without_running(self):
        h = self.harness(fake("alpha"), fake("beta", modes={"default": {"format": None, "why": "no such mode"}}))
        result = h.run(modes=["default"])
        self.assertEqual(statuses(result, decryptor="beta"), {EXPECTED_NO})
        self.assertEqual(statuses(result, encryptor="beta"), {EXPECTED_NO})
        self.assertEqual(statuses(result, encryptor="alpha", decryptor="alpha"), {PASS})
        cell = next(c for c in result.cells if c.decryptor == "beta")
        self.assertNotIn("decrypt", cell.evidence)

    def test_jasypt_cli_style_is_wrapped_and_unwrapped(self):
        h = self.harness(fake("alpha"), fake("javaref", style="jasypt-cli",
                                             modes={"default": {"format": None, "why": "no such mode"},
                                                    "jasypt": {"format": "family", "args": ["algorithm=DES"]},
                                                    "jasypt-strong": {"format": "family", "args": ["algorithm=AES"]}}))
        result = h.run(modes=["jasypt", "jasypt-strong"], plaintexts=MIXED)
        self.assertEqual(statuses(result), {PASS})

    def test_jasypt_cli_error_with_exit_zero_is_still_a_failure(self):
        h = self.harness(fake("alpha"), fake("javaref", style="jasypt-cli",
                                             modes={"default": {"format": None, "why": "no such mode"},
                                                    "jasypt": {"format": "family", "args": ["algorithm=DES"]},
                                                    "jasypt-strong": {"format": "family", "args": ["algorithm=AES"]}}))
        result = h.run(modes=["jasypt"], sabotage="wrong-password")
        self.assertEqual(statuses(result), {FAIL})

    def test_declared_lossy_arguments_skip_non_ascii_cells_with_a_reason(self):
        from compat import platforms
        here = platforms.os_name()
        h = self.harness(fake("alpha"), fake("javaref", style="jasypt-cli", argv_lossy={here: "declared for the test"},
                                             modes={"default": {"format": None, "why": "no such mode"},
                                                    "jasypt": {"format": "family", "args": ["algorithm=DES"]},
                                                    "jasypt-strong": {"format": "family", "args": ["algorithm=AES"]}}))
        result = h.run(modes=["jasypt"], plaintexts=MIXED, passwords=PW_BOTH)
        skipped = [c for c in result.cells if c.status == SKIP]
        self.assertTrue(skipped)
        self.assertTrue(all("declared for the test" in c.reason for c in skipped))
        self.assertEqual(statuses(result, encryptor="javaref", plaintext="ascii", password="ascii"), {PASS})
        self.assertEqual(statuses(result, encryptor="javaref", plaintext="non-ascii"), {SKIP})

    def test_reports_name_versions_sources_and_every_status(self):
        h = self.harness(fake("alpha"), fake("beta", flaws="trailing-space"))
        result = h.run(modes=["default"])
        md = report.markdown(result, strict=False)
        self.assertIn("fake participant", md)
        self.assertIn("9.9.9", md)
        self.assertIn("**FAIL", md)
        doc = json.loads(report.to_json(result, strict=False))
        self.assertEqual(doc["verdict"], "FAIL")
        self.assertEqual(doc["counts"][FAIL], 2)


class HelperTest(unittest.TestCase):
    def test_strip_eol_removes_exactly_one_terminator(self):
        self.assertEqual(invoke.strip_eol(b"a\n"), b"a")
        self.assertEqual(invoke.strip_eol(b"a\r\n"), b"a")
        self.assertEqual(invoke.strip_eol(b"a\n\n"), b"a\n")
        self.assertEqual(invoke.strip_eol(b"a "), b"a ")
        self.assertEqual(invoke.strip_eol(b""), b"")

    def test_inputs_are_nfc_and_cover_the_briefed_cases(self):
        ids = [v.id for v in inputs.PLAINTEXTS]
        self.assertEqual(ids, ["ascii", "punctuation", "long-200", "non-ascii", "zero"])
        self.assertEqual(len(inputs.PLAINTEXTS[2].text), 200)
        self.assertEqual(inputs.PLAINTEXTS[4].text, "0")
        self.assertFalse(inputs.PASSWORDS[1].is_ascii)
        self.assertTrue(any(ord(c) > 0xFFFF for c in inputs.PLAINTEXTS[3].text))

    def test_display_hides_local_paths(self):
        shown = invoke.display(["/home/x/.participants/go/cli", "-p", "a b"], {"X_PASSWORD": "p"},
                               {"/home/x/.participants": "$PARTICIPANTS"})
        self.assertEqual(shown, "X_PASSWORD=p '$PARTICIPANTS/go/cli' -p 'a b'")

    def test_participants_file_is_valid(self):
        participants = data.load(Path(__file__).resolve().parent.parent / "participants.json")
        ids = [p.id for p in participants]
        self.assertEqual(ids, ["gocrypt", "rustcrypt", "nodecrypt", "pycrypt", "phpcrypt", "javacrypt", "jasypt"])
        self.assertTrue(next(p for p in participants if p.id == "gocrypt").reference)
        for p in participants:
            if p.id != "jasypt":
                self.assertIn("git", p.sources, p.id)
                self.assertTrue(p.has_alternate_transport, p.id)


if __name__ == "__main__":
    unittest.main()
