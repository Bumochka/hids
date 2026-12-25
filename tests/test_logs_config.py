import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from tempfile import TemporaryDirectory

from hids.config import AgentConfig, ConfigError, LogsConfig, load_config, validate_config


class LogsConfigTests(unittest.TestCase):
    def setUp(self):
        self.agent = {"interval_seconds": 10}

    def test_legacy_config(self):
        self.assertIsNone(validate_config({"agent": self.agent}).logs)

    def test_defaults_without_fim(self):
        config = validate_config({"agent": self.agent, "logs": {"auth_log": "/var/log/auth.log"}})
        self.assertIsNone(config.fim)
        self.assertEqual(config.logs.threshold, 5)
        self.assertEqual(config.logs.window_seconds, 60)
        with self.assertRaises(FrozenInstanceError):
            config.logs.threshold = 1

    def test_toml_with_fim_and_missing_log(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        path = root / "agent.toml"
        log = root / "вход в систему.log"
        path.write_text(
            '[agent]\ninterval_seconds = 10\n[fim]\nfiles = ["/etc/hosts"]\n'
            f'[logs]\nauth_log = "{log}"\nthreshold = 3\nwindow_seconds = 120\n',
            encoding="utf-8",
        )
        config = validate_config(load_config(path))
        self.assertEqual(config.fim.files, (Path("/etc/hosts"),))
        self.assertEqual(config.logs, LogsConfig(log, 3, 120))
        self.assertFalse(log.exists())

    def test_invalid_section_or_key(self):
        for section in ([], "on", {}, {"auth_log": "/tmp/auth.log", "treshold": 3}):
            with self.subTest(section=section):
                with self.assertRaisesRegex(ConfigError, "logs"):
                    validate_config({"agent": self.agent, "logs": section})

    def test_invalid_log_paths(self):
        for path in (False, [], "", " ", "auth.log", "/", "/tmp/", "/tmp/.",
                     "/tmp/../auth.log", "/tmp/a\x00b", "C:/auth.log"):
            with self.subTest(path=path):
                with self.assertRaisesRegex(ConfigError, r"logs\.auth_log"):
                    validate_config({"agent": self.agent, "logs": {"auth_log": path}})

    def test_strict_positive_integers(self):
        for key in ("threshold", "window_seconds"):
            for value in (0, -1, True, False, 1.0, "5", []):
                with self.subTest(key=key, value=value):
                    section = {"auth_log": "/tmp/auth.log", key: value}
                    with self.assertRaisesRegex(ConfigError, rf"logs\.{key}"):
                        validate_config({"agent": self.agent, "logs": section})

    def test_direct_construction(self):
        logs = LogsConfig(Path("/tmp/auth.log"), threshold=1, window_seconds=1)
        self.assertIs(AgentConfig(10, logs=logs).logs, logs)
        with self.assertRaises(ConfigError):
            AgentConfig(10, logs={})
