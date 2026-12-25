import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from hids.config import ConfigError, load_config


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
