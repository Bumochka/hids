import tomllib
import unittest
from dataclasses import FrozenInstanceError
from ipaddress import IPv4Address

from hids.config import AgentConfig, ConfigError, PortsConfig, validate_config
from hids.ports.listeners import Tcp4Listener


class PortsConfigTests(unittest.TestCase):
    def parse(self, values):
        return validate_config({
            "agent": {"interval_seconds": 1},
            "ports": {"allowed_listeners": values},
        }).ports

    def test_absent_section_and_explicit_empty_list(self):
        self.assertIsNone(validate_config({"agent": {"interval_seconds": 1}}).ports)
        self.assertEqual(self.parse([]), PortsConfig())

    def test_toml_distinguishes_bindings(self):
        config = validate_config(tomllib.loads("""
            [agent]
            interval_seconds = 1
            [ports]
            allowed_listeners = ["127.0.0.1:8080", "0.0.0.0:8080", "192.0.2.1:65535"]
        """))
        self.assertEqual(config.ports.allowed_listeners, {
            Tcp4Listener(IPv4Address("127.0.0.1"), 8080),
            Tcp4Listener(IPv4Address("0.0.0.0"), 8080),
            Tcp4Listener(IPv4Address("192.0.2.1"), 65535),
        })

    def test_immutable_copy(self):
        values = ["127.0.0.1:1"]
        ports = self.parse(values)
        values.clear()
        self.assertIsInstance(ports.allowed_listeners, frozenset)
        self.assertIn(Tcp4Listener(IPv4Address("127.0.0.1"), 1), ports.allowed_listeners)
        with self.assertRaises(FrozenInstanceError):
            ports.allowed_listeners = frozenset()

    def test_invalid_section_or_key(self):
        for section in (True, [], {}, {"allowed_listeners": [], "extra": 1}):
            with self.subTest(section=section), self.assertRaisesRegex(ConfigError, "ports"):
                validate_config({"agent": {"interval_seconds": 1}, "ports": section})

    def test_requires_array(self):
        for value in (None, "127.0.0.1:22", True, 22, {}):
            with self.subTest(value=value), self.assertRaisesRegex(ConfigError, "allowed_listeners"):
                self.parse(value)

    def test_invalid_endpoint_reports_index(self):
        for value in (True, 80, "", "localhost:80", "::1:80", "256.0.0.1:80", "127.0.0.1",
                      "127.0.0.1:", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:-1",
                      "127.0.0.1: 80", "127.0.0.1:1_2", "127.0.0.1:８０"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ConfigError, r"ports\.allowed_listeners\[1\]"):
                    self.parse(["127.0.0.1:22", value])

    def test_duplicates_after_parsing(self):
        for port in ("80", "080"):
            with self.subTest(port=port), self.assertRaisesRegex(ConfigError, "повторяет"):
                self.parse(["127.0.0.1:80", f"127.0.0.1:{port}"])

    def test_direct_construction(self):
        with self.assertRaises(ConfigError):
            AgentConfig(1, ports={})
        with self.assertRaises(ConfigError):
            PortsConfig(set())
        for item in ("127.0.0.1:80", Tcp4Listener("localhost", 80),
                     Tcp4Listener(IPv4Address("127.0.0.1"), True)):
            with self.subTest(item=item), self.assertRaises(ConfigError):
                PortsConfig(frozenset({item}))
