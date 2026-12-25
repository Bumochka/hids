import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import TIMEOUT_MAX

from hids.config import AgentConfig, ConfigError, load_config, validate_config


class LoadConfigTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "агент.toml"

    def test_reads_sections_and_preserves_types(self):
        self.path.write_text(
            '[agent]\ninterval_seconds = 10\nname = "узел"\n', encoding="utf-8"
        )
        self.assertEqual(
            load_config(str(self.path)),
            {"agent": {"interval_seconds": 10, "name": "узел"}},
        )

    def test_empty_file_has_no_implicit_defaults(self):
        self.path.touch()
        self.assertEqual(load_config(self.path), {})

    def test_missing_file(self):
        with self.assertRaises(ConfigError) as error:
            load_config(self.path)
        self.assertIn(str(self.path), str(error.exception))
        self.assertIsInstance(error.exception.__cause__, FileNotFoundError)

    def test_invalid_toml(self):
        self.path.write_text("[agent\n", encoding="utf-8")
        with self.assertRaisesRegex(ConfigError, "TOML") as error:
            load_config(self.path)
        self.assertIn(str(self.path), str(error.exception))

    def test_invalid_utf8(self):
        self.path.write_bytes(b"\xff")
        with self.assertRaisesRegex(ConfigError, "UTF-8"):
            load_config(self.path)


class ValidateConfigTests(unittest.TestCase):
    def test_interval_must_fit_runner_wait(self):
        with self.assertRaisesRegex(ConfigError, "interval_seconds"):
            AgentConfig(int(TIMEOUT_MAX) + 1)

    def test_log_level(self):
        agent = {"interval_seconds": 10}
        self.assertEqual(validate_config({"agent": agent}).log_level, "INFO")
        for level in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
            with self.subTest(level=level):
                config = validate_config({"agent": {**agent, "log_level": level}})
                self.assertEqual(config.log_level, level)

    def test_invalid_log_levels(self):
        for level in ("debug", "VERBOSE", 10, True, []):
            with self.subTest(level=level):
                with self.assertRaisesRegex(ConfigError, r"agent\.log_level"):
                    validate_config({"agent": {"interval_seconds": 10, "log_level": level}})

    def test_example_config(self):
        path = Path(__file__).resolve().parents[1] / "config" / "hids.toml"
        config = validate_config(load_config(path))
        self.assertIsInstance(config, AgentConfig)
        self.assertGreater(config.interval_seconds, 0)

    def test_minimum_interval_and_immutability(self):
        config = validate_config({"agent": {"interval_seconds": 1}})
        self.assertEqual(config.interval_seconds, 1)
        with self.assertRaises(FrozenInstanceError):
            config.interval_seconds = 0

    def test_invalid_intervals(self):
        for value in (0, -1, True, False, 1.0, "10", [], {}):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ConfigError, r"agent\.interval_seconds"):
                    validate_config({"agent": {"interval_seconds": value}})

    def test_invalid_structure(self):
        cases = [
            ({}, r"\[agent\]"),
            ({"agent": "on"}, r"\[agent\]"),
            ({"agent": {}}, r"agent\.interval_seconds"),
            ({"agent": {"interval_seconds": 1}, "agnt": {}}, "agnt"),
            ({"agent": {"interval_seconds": 1, "extra": 2}}, r"agent\.extra"),
        ]
        for data, message in cases:
            with self.subTest(data=data):
                with self.assertRaisesRegex(ConfigError, message):
                    validate_config(data)
