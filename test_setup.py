"""Offline regression tests for setup files. No services are started."""
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import defendos


class SetupFileTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "setup.env"

    def test_secret_space_survives_the_interactive_prompt(self):
        key = next(iter(defendos.SETUP_SECRET_FIELDS))
        with patch.object(defendos, "getpass", return_value="  padded  "):
            raw = defendos.prompt_wizard_field({"key": key, "label": "Secret"}, "", secret_present=False)
        self.assertEqual(defendos.normalize_setup_value(key, raw), "  padded  ")

    def test_round_trip_quotes_and_backslashes(self):
        values = ["", "  padded  ", "été", "a=b # c", "'quoted'", 'a"b"', r'c:\new\"file"\\']
        for original in values:
            with self.subTest(original=original), patch.dict(os.environ, {}, clear=True):
                defendos.write_text(self.path, defendos.render_env_file({"SAMPLE": original}))
                self.assertEqual(defendos.read_env_settings(self.path)["SAMPLE"], original)
                defendos.load_env_file(self.path)
                self.assertEqual(os.environ["SAMPLE"], original)

    def test_manual_file_preserves_literals_and_environment_precedence(self):
        self.path.write_text("A='a\\nb'\nB=\"b\\nc\"\nC=don't\n=ignored\n", encoding="utf-8")
        with patch.dict(os.environ, {"A": "existing"}, clear=True):
            defendos.load_env_file(self.path)
            self.assertEqual(os.environ["A"], "existing")
            defendos.load_env_file(self.path, override=True)
            self.assertEqual(dict(os.environ), {"A": r"a\nb", "B": r"b\nc", "C": "don't"})

    def test_rejects_extra_lines_before_replacing_file(self):
        defendos.write_text(self.path, "A=original\n")
        for separator in ["\r", "\n", "\x00", "\u2028", "\x85"]:
            with self.subTest(separator=separator), self.assertRaises(ValueError):
                content = defendos.render_env_file({"SAMPLE": f"a{separator}B=value"})
                defendos.write_text(self.path, content)
        self.assertEqual(self.path.read_text(), "A=original\n")

    def test_private_atomic_write_and_failure_cleanup(self):
        self.path.write_text("previous")
        self.path.chmod(0o644)
        with patch.object(Path, "replace", side_effect=OSError), self.assertRaises(OSError):
            defendos.write_text(self.path, "incomplete")
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        self.assertEqual(self.path.read_text(), "previous")
        defendos.write_text(self.path, "saved")
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(self.path.read_text(), "saved")


if __name__ == "__main__":
    unittest.main()
