import json
import socket
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from hids.config import AgentConfig, PortsConfig
from hids.native import NativeLibraryError, Tcp4Socket
from hids.ports.monitor import PortMonitor
from hids.runner import AgentRunner


class PortMonitorTests(unittest.TestCase):
    def setUp(self):
        config = PortsConfig()
        self.events = []
        self.runner = AgentRunner(
            AgentConfig(1, ports=config),
            {"ports": PortMonitor(config).check},
            self.events.append,
        )

    @patch("hids.ports.monitor.list_tcp4_sockets")
    def test_failed_scan_preserves_history_and_recovers(self, scan):
        first = Tcp4Socket(local_address=b"127.0.0.1", local_port=8080, state=10)
        second = Tcp4Socket(local_address=b"127.0.0.1", local_port=9090, state=10)
        scan.side_effect = [[first], PermissionError(), [first, second]]
        self.assertTrue(self.runner.run_once())
        with self.assertLogs("hids.runner", level="ERROR") as logs:
            self.assertFalse(self.runner.run_once())
        self.assertIn("/proc/net/tcp", logs.output[0])
        self.assertTrue(self.runner.run_once())
        self.assertEqual([e.details["local_port"] for e in self.events], [8080, 9090])

    @patch("hids.ports.monitor.list_tcp4_sockets")
    def test_library_failure_is_actionable(self, scan):
        scan.side_effect = NativeLibraryError("libhids.so")
        with self.assertLogs("hids.runner", level="ERROR") as logs:
            self.assertFalse(self.runner.run_once())
        self.assertIn("make native", logs.output[0])
        self.assertNotIn("Traceback", logs.output[0])
        self.assertEqual(self.events, [])

    def test_ports_only_cli_once_respects_allowlist(self):
        root = Path(__file__).resolve().parents[1]
        subprocess.run(["make", "native"], cwd=root, check=True, timeout=30)
        config = Path(self.enterContext(TemporaryDirectory())) / "agent.toml"
        server = self.enterContext(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        server.bind(("127.0.0.1", 0))
        server.listen()
        address, port = server.getsockname()
        for allowed, expected in (([], 1), ([f"{address}:{port}"], 0)):
            with self.subTest(allowed=allowed):
                config.write_text(
                    '[agent]\ninterval_seconds = 1\n[ports]\n'
                    f'allowed_listeners = {json.dumps(allowed)}\n', encoding="utf-8"
                )
                result = subprocess.run(
                    [sys.executable, "-B", "-m", "hids", "--config", str(config), "--once"],
                    cwd=root, capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                events = [json.loads(line) for line in result.stdout.splitlines()]
                matches = [e for e in events if e["details"] ==
                           {"local_address": address, "local_port": port}]
                self.assertEqual([e["event_type"] for e in matches],
                                 ["unexpected_tcp_listener"] * expected)
