import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from tempfile import TemporaryDirectory

from hids.config import ConfigError, FimConfig, load_config, validate_config


class FimConfigTests(unittest.TestCase):
    def setUp(self):
        self.agent = {"interval_seconds": 10}

    def test_legacy_config_without_fim(self):
        self.assertIsNone(validate_config({"agent": self.agent}).fim)

    def test_toml_with_missing_targets(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        path = directory / "agent.toml"
        path.write_text(
            '[agent]\ninterval_seconds = 10\n[fim]\n'
            f'files = ["{directory}/мой файл.conf"]\n'
            f'directories = ["{directory}/logs"]\nrecursive = true\n',
            encoding="utf-8",
        )
        fim = validate_config(load_config(path)).fim
        self.assertEqual(fim.files, (directory / "мой файл.conf",))
        self.assertEqual(fim.directories, (directory / "logs",))
        self.assertTrue(fim.recursive)
        with self.assertRaises(FrozenInstanceError):
            fim.recursive = False

    def test_each_list_can_be_used_alone(self):
        for key in ("files", "directories"):
            with self.subTest(key=key):
                paths = ["/tmp/a", "/tmp/b"]
                fim = validate_config({"agent": self.agent, "fim": {key: paths}}).fim
                paths.clear()
                self.assertEqual(getattr(fim, key), (Path("/tmp/a"), Path("/tmp/b")))
                self.assertFalse(fim.recursive)

    def test_invalid_section(self):
        for section in ([], "on", {}, {"files": [], "directories": []},
                        {"files": ["/tmp/a"], "recursve": True}):
            with self.subTest(section=section):
                with self.assertRaisesRegex(ConfigError, "fim"):
                    validate_config({"agent": self.agent, "fim": section})

    def test_invalid_paths(self):
        for paths in ("/tmp/a", [42], [""], ["  "], ["relative"], ["C:/test"],
                      ["/tmp/../etc"], ["/tmp/a\x00b"]):
            with self.subTest(paths=paths):
                with self.assertRaisesRegex(ConfigError, r"fim\.files"):
                    validate_config({"agent": self.agent, "fim": {"files": paths}})

    def test_duplicate_targets(self):
        for section in (
            {"files": ["/tmp/a", "/tmp/./a"]},
            {"directories": ["/tmp/a/", "/tmp/a"]},
            {"files": ["/tmp/a"], "directories": ["/tmp/a"]},
        ):
            with self.subTest(section=section):
                with self.assertRaisesRegex(ConfigError, "повторяет"):
                    validate_config({"agent": self.agent, "fim": section})

    def test_recursive_is_strictly_boolean(self):
        for value in (1, 0, "true", []):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ConfigError, r"fim\.recursive"):
                    FimConfig(directories=(Path("/tmp"),), recursive=value)
