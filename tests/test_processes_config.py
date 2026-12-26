import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from tempfile import TemporaryDirectory

from hids.config import AgentConfig, ConfigError, ProcessesConfig, load_config, validate_config


class ProcessesConfigTests(unittest.TestCase):
    def setUp(self):
        self.agent = {"interval_seconds": 10}

    def test_optional_section(self):
        self.assertIsNone(validate_config({"agent": self.agent}).processes)

    def test_toml_with_fim_and_logs(self):
        path = Path(self.enterContext(TemporaryDirectory())) / "agent.toml"
        path.write_text(
            '[agent]\ninterval_seconds = 10\n[fim]\nfiles = ["/etc/hosts"]\n'
            '[logs]\nauth_log = "/tmp/auth.log"\n'
            '[processes]\nwatch_names = ["sleep", "hids-demo"]\n',
            encoding="utf-8",
        )
        config = validate_config(load_config(path))
        self.assertIsNotNone(config.fim)
        self.assertIsNotNone(config.logs)
        self.assertEqual(config.processes, ProcessesConfig(("sleep", "hids-demo")))

    def test_exact_names_and_immutable_copy(self):
        names = ["sleep", "Sleep", "test: sleeper", "агент"]
        expected = tuple(names)
        config = validate_config({"agent": self.agent, "processes": {"watch_names": names}})
        names.clear()
        self.assertEqual(config.processes.watch_names, expected)
        with self.assertRaises(FrozenInstanceError):
            config.processes.watch_names = ()

    def test_invalid_section_or_key(self):
        for section in (False, [], "sleep", {}, {"watch_names": ["sleep"], "extra": 1}):
            with self.subTest(section=section), self.assertRaisesRegex(ConfigError, "processes"):
                validate_config({"agent": self.agent, "processes": section})

    def test_requires_nonempty_array(self):
        for names in (None, False, "sleep", [], {}, ("sleep",)):
            with self.subTest(names=names):
                with self.assertRaisesRegex(ConfigError, r"processes\.watch_names"):
                    validate_config({"agent": self.agent, "processes": {"watch_names": names}})

    def test_invalid_or_duplicate_name_reports_index(self):
        for name in (1, True, [], "", "   ", "/bin/sleep", "a\x00b", "a\nb", "sleep"):
            section = {"watch_names": ["sleep", name]}
            with self.subTest(name=name):
                with self.assertRaisesRegex(ConfigError, r"processes\.watch_names\[1\]"):
                    validate_config({"agent": self.agent, "processes": section})

    def test_native_buffer_limit_in_utf8_bytes(self):
        ProcessesConfig(("я" * 31 + "a",))
        with self.assertRaisesRegex(ConfigError, "63"):
            ProcessesConfig(("я" * 32,))

    def test_direct_construction(self):
        processes = ProcessesConfig(("sleep",))
        self.assertIs(AgentConfig(10, processes=processes).processes, processes)
        with self.assertRaises(ConfigError):
            AgentConfig(10, processes={})
        with self.assertRaises(ConfigError):
            ProcessesConfig(["sleep"])
