import json
import os
import select
import signal
import socket
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from scripts.setup_lab import create_lab
from scripts.simulate_port import simulate_port


PROJECT = Path(__file__).resolve().parents[1]


class PortDemoTests(unittest.TestCase):
    def setUp(self):
        parent = Path(self.enterContext(TemporaryDirectory()))
        with patch("scripts.setup_lab.list_tcp4_sockets", return_value=[]):
            self.root = create_lab(parent)
        self.config = self.root / "hids.toml"
        self.command = [sys.executable, "-B", "-m", "scripts.simulate_port"]

    def assert_released(self, port):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", port))

    def test_loopback_and_cleanup_on_exception(self):
        with self.assertRaisesRegex(RuntimeError, "interrupted"):
            with simulate_port(self.root) as listener:
                self.assertEqual(str(listener.address), "127.0.0.1")
                self.assertGreater(listener.port, 0)
                raise RuntimeError("interrupted")
        self.assert_released(listener.port)

    def test_disabled_monitor_refused(self):
        text = self.config.read_text(encoding="utf-8")
        self.config.write_text(text.replace("[ports]\nallowed_listeners = []", ""), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "ports"):
            with simulate_port(self.root):
                self.fail("Unexpected listener")

    @patch("scripts.simulate_port.socket.socket")
    def test_allowed_candidate_skipped_before_listen(self, factory):
        text = self.config.read_text(encoding="utf-8")
        self.config.write_text(text.replace("allowed_listeners = []",
                                            'allowed_listeners = ["127.0.0.1:8080"]'),
                               encoding="utf-8")
        server = factory.return_value.__enter__.return_value
        server.getsockname.side_effect = [("127.0.0.1", 8080), ("127.0.0.1", 9090)]
        with simulate_port(self.root) as listener:
            self.assertEqual(listener.port, 9090)
        self.assertEqual(factory.call_count, 2)
        server.listen.assert_called_once()

    def test_invalid_duration(self):
        for value in ("0", "301", "1.5"):
            with self.subTest(value=value):
                result = subprocess.run(
                    self.command + ["--lab", self.root, "--duration", value],
                    cwd=PROJECT, capture_output=True, timeout=5,
                )
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")

    def test_explicit_lab_and_normal_exit(self):
        result = subprocess.run(
            self.command + ["--lab", self.root, "--duration", "1"],
            cwd=PROJECT, text=True, capture_output=True, check=True, timeout=6,
        )
        address, port = result.stdout.split()[1].split(":")
        self.assertEqual(address, "127.0.0.1")
        self.assert_released(int(port))

    def test_running_demo_detected_by_agent_and_stopped_by_sigint(self):
        subprocess.run(["make", "native"], cwd=PROJECT, check=True, timeout=30)
        with subprocess.Popen(
            self.command + ["--duration", "30"], cwd=PROJECT,
            env={**os.environ, "HIDS_LAB": str(self.root)},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as demo:
            try:
                self.assertTrue(select.select([demo.stdout], [], [], 5)[0])
                line = demo.stdout.readline()
                self.assertTrue(line.startswith("LISTEN 127.0.0.1:"), line)
                port = int(line.split()[1].split(":")[1])
                self.assertFalse((self.root / "alerts.jsonl").exists())
                result = subprocess.run(
                    [sys.executable, "-B", "-m", "hids", "--config", self.config,
                     "--baseline", self.root / "baseline.json", "--once"],
                    cwd=PROJECT, text=True, capture_output=True, check=True, timeout=10,
                )
                self.assertIsNone(demo.poll())
            finally:
                demo.send_signal(signal.SIGINT)
                _, stderr = demo.communicate(timeout=5)

        self.assertEqual(demo.returncode, 130, stderr)
        self.assert_released(port)
        journal = (self.root / "alerts.jsonl").read_text(encoding="utf-8")
        for output in (result.stdout, journal):
            events = [json.loads(line) for line in output.splitlines()]
            self.assertFalse(any(e["source"] == "fim" for e in events))
            event, = [e for e in events if e["source"] == "ports" and
                      e["details"] == {"local_address": "127.0.0.1", "local_port": port}]
            self.assertEqual(event["event_type"], "unexpected_tcp_listener")
            self.assertEqual(event["severity"], "MEDIUM")
