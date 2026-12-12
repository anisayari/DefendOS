"""Offline saves with an isolated settings directory and fake dashboard requests."""
import json
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import defendos


class LiveSetupTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for override in (
            patch.dict(os.environ, {"DEFENDOS_IMAP_PASSWORD": "  inherited example  "}, clear=True),
            patch.object(defendos, "__file__", str(self.root / "defendos.py")),
        ):
            override.start()
            self.addCleanup(override.stop)
        self.path = self.root / "defendos.env"
        self.path.write_text("DEFENDOS_DASHBOARD_PORT=8811\nCUSTOM=keep\n", encoding="utf-8")
        self.config = defendos.build_config()

    def test_bad_field_does_not_change_any_setting(self):
        original = self.path.read_bytes()
        active = dict(os.environ)
        for field in defendos.SETUP_PORT_FIELDS | defendos.SETUP_DURATION_FIELDS:
            bad = ["bad", "-1", {"invalid": True}]
            if field in defendos.SETUP_PORT_FIELDS:
                bad.extend(["65536", "0"])
            for value in bad:
                with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, field):
                    defendos.save_setup_values(self.config, {field: value, "DEFENDOS_SMTP_HOST": "test"})
                self.assertEqual(self.path.read_bytes(), original)
                self.assertEqual(dict(os.environ), active)

    def test_zero_disables_timeout_and_port_bounds_work(self):
        for port in (1, 65535):
            config = defendos.save_setup_values(self.config, {
                "DEFENDOS_DASHBOARD_PORT": port, "DEFENDOS_CODEX_TIMEOUT_SECONDS": 0,
            })
            self.assertEqual(config.dashboard_port, port)
            self.assertEqual(config.codex_timeout_seconds, 0)
            self.assertEqual(defendos.read_env_settings(self.path)["CUSTOM"], "keep")

    def test_environment_secret_survives_without_being_copied(self):
        updated = defendos.save_setup_values(self.config, {
            "DEFENDOS_IMAP_PASSWORD": "",
            "DEFENDOS_SMTP_PASSWORD": "  example  ",
        })
        self.assertEqual(updated.imap_password, "  inherited example  ")
        self.assertEqual(updated.smtp_password, "  example  ")
        self.assertNotIn("inherited example", self.path.read_text())
        self.assertNotIn("example  ", json.dumps(defendos.build_setup_payload(updated)))
        cleared = defendos.save_setup_values(updated, {"DEFENDOS_SMTP_PASSWORD": "__CLEAR__"})
        self.assertIsNone(cleared.smtp_password)
        self.assertEqual(cleared.imap_password, "  inherited example  ")

    def test_external_file_replaced_and_removed(self):
        external = self.root / "extra.env"
        for value in ("one", "two"):
            external.write_text(f"DEFENDOS_SMTP_PASSWORD={value}\n", encoding="utf-8")
            self.config = defendos.save_setup_values(
                self.config, {"DEFENDOS_EXTERNAL_ENV_FILES": str(external)}
            )
            self.assertEqual(self.config.smtp_password, value)
        updated = defendos.save_setup_values(self.config, {"DEFENDOS_EXTERNAL_ENV_FILES": ""})
        self.assertIsNone(updated.smtp_password)
        self.assertFalse(os.environ.get("DEFENDOS_SMTP_PASSWORD"))

    def test_invalid_external_file_and_failed_write_are_retryable(self):
        original = self.path.read_bytes()
        active = dict(os.environ)
        external = self.root / "extra.env"
        for value in ("unprintable-sample", "65536"):
            external.write_text(f"DEFENDOS_SMTP_PORT={value}\n", encoding="utf-8")
            with self.assertRaises(ValueError) as error:
                defendos.save_setup_values(self.config, {"DEFENDOS_EXTERNAL_ENV_FILES": str(external)})
            self.assertNotIn(value, str(error.exception))
        with patch.object(Path, "replace", side_effect=OSError), self.assertRaises(OSError):
            defendos.save_setup_values(self.config, {"DEFENDOS_DASHBOARD_PORT": "8888"})
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(dict(os.environ), active)
        updated = defendos.save_setup_values(self.config, {"DEFENDOS_DASHBOARD_PORT": "8888"})
        self.assertEqual(updated.dashboard_port, 8888)

    def test_simultaneous_partial_updates_preserve_other_fields(self):
        changes = {field: str(4000 + i) for i, field in enumerate(sorted(defendos.SETUP_PORT_FIELDS))}
        with ThreadPoolExecutor(max_workers=3) as executor:
            list(executor.map(lambda item: defendos.save_setup_values(self.config, dict([item])), changes.items()))
        saved = defendos.read_env_settings(self.path)
        for field, value in changes.items():
            self.assertEqual(saved[field], value)
            self.assertEqual(os.environ[field], value)

    def test_setup_endpoint_rejects_bad_input_and_compares_effective_bind(self):
        # No HTTP server, status collection, inventory or event log.
        handler = object.__new__(defendos.DefendOSHandler)
        handler.server = SimpleNamespace(defend_config=self.config)
        handler.path = "/api/setup"
        handler.send_json = Mock()
        with patch.object(defendos, "build_status_payload", side_effect=lambda config: {}), \
                patch.object(defendos, "append_event") as events:
            for body in ({}, {"DEFENDOS_DASHBOARD_PORT": "not-a-number"}):
                handler.read_json_body = Mock(return_value=body)
                handler.do_POST()
                self.assertEqual(handler.send_json.call_args.kwargs["status"], 400)
                self.assertIs(handler.server.defend_config, self.config)
            events.assert_not_called()
            for port, expected in (("8811", False), ("8812", True)):
                handler.read_json_body = Mock(return_value={"DEFENDOS_DASHBOARD_PORT": port})
                handler.do_POST()
                result = handler.send_json.call_args.args[0]
                self.assertEqual(result["setup_saved"]["restart_required"], expected)


if __name__ == "__main__":
    unittest.main()
