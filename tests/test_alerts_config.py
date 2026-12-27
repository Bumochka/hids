import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from tempfile import TemporaryDirectory

from hids.config import AgentConfig, AlertsConfig, ConfigError, load_config, validate_config
from hids.events import Severity


class AlertsConfigTests(unittest.TestCase):
    def setUp(self):
        self.agent = {"interval_seconds": 1, "log_level": "WARNING"}
        self.path = "/tmp/hids/alerts.jsonl"

    def parse(self, **options):
        return validate_config({"agent": self.agent, "alerts": {"file": self.path, **options}})

    def test_optional_section(self):
        self.assertIsNone(validate_config({"agent": self.agent}).alerts)

    def test_defaults_are_independent_of_logging(self):
        config = self.parse()
        self.assertEqual(config.log_level, "WARNING")
        self.assertIs(config.alerts.min_severity, Severity.INFO)
        self.assertEqual(config.alerts.dedup_seconds, 0)
        with self.assertRaises(FrozenInstanceError):
            config.alerts.dedup_seconds = 1

    def test_toml_does_not_create_output(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        path = root / "logs" / "события.jsonl"
        config = root / "agent.toml"
        config.write_text(
            '[agent]\ninterval_seconds = 1\n[alerts]\n'
            f'file = "{path}"\nmin_severity = "MEDIUM"\ndedup_seconds = 60\n',
            encoding="utf-8",
        )
        self.assertEqual(validate_config(load_config(config)).alerts,
                         AlertsConfig(path, Severity.MEDIUM, 60))
        self.assertFalse(path.parent.exists())

    def test_invalid_section_or_key(self):
        for section in (True, [], {}, {"file": self.path, "severity": "INFO"}):
            with self.subTest(section=section), self.assertRaisesRegex(ConfigError, "alerts"):
                validate_config({"agent": self.agent, "alerts": section})

    def test_file_paths(self):
        for value in (True, [], "", " ", "alerts.jsonl", "/", "/tmp/", "/tmp/.",
                      "/tmp/../alerts", "/tmp/bad\x00file", "C:/alerts.jsonl"):
            with self.subTest(value=value), self.assertRaisesRegex(ConfigError, r"alerts\.file"):
                self.parse(file=value)

    def test_severity_enum(self):
        for level in Severity:
            self.assertIs(self.parse(min_severity=level.value).alerts.min_severity, level)
        for value in ("DEBUG", "WARNING", "high", 1, True, []):
            with self.subTest(value=value), self.assertRaisesRegex(ConfigError, "min_severity"):
                self.parse(min_severity=value)

    def test_dedup_interval(self):
        for value in (-1, 0.5, True, False, "60", []):
            with self.subTest(value=value), self.assertRaisesRegex(ConfigError, "dedup_seconds"):
                self.parse(dedup_seconds=value)

    def test_input_conflicts(self):
        for inputs in ({"logs": {"auth_log": self.path}},
                       {"fim": {"files": [self.path]}},
                       {"fim": {"directories": ["/tmp/hids"]}},
                       {"fim": {"directories": ["/tmp"], "recursive": True}}):
            with self.subTest(inputs=inputs), self.assertRaisesRegex(ConfigError, "alerts.file"):
                validate_config({"agent": self.agent, "alerts": {"file": self.path}, **inputs})

    def test_nonrecursive_parent_is_allowed(self):
        config = validate_config({"agent": self.agent, "alerts": {"file": self.path},
                                  "fim": {"directories": ["/tmp"], "recursive": False}})
        self.assertEqual(config.alerts.file, Path(self.path))

    def test_direct_construction(self):
        with self.assertRaises(ConfigError):
            AgentConfig(1, alerts={})
        with self.assertRaises(ConfigError):
            AlertsConfig(Path(self.path), min_severity="HIGH")
