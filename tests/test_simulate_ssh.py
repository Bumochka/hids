import json
import os
import select
import subprocess
import sys
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from hids.logs.ssh import parse_ssh_line
from scripts.setup_lab import create_lab
from scripts.simulate_ssh import simulate_ssh


PROJECT = Path(__file__).resolve().parents[1]


class SSHDemoTests(unittest.TestCase):
    def setUp(self):
        self.parent = Path(self.enterContext(TemporaryDirectory()))
        with patch("scripts.setup_lab.list_tcp4_sockets", return_value=[]):
            self.root = create_lab(self.parent)
        self.log = self.root / "auth.log"
        self.config = self.root / "hids.toml"

    def replace_setting(self, old, new):
        text = self.config.read_text(encoding="utf-8")
        self.assertIn(old, text)
        self.config.write_text(text.replace(old, new), encoding="utf-8")

    def test_append_parseable_records_at_configured_threshold(self):
        self.replace_setting("threshold = 3", "threshold = 5")
        self.log.write_bytes(b"existing\n")
        self.assertEqual(simulate_ssh(self.root), 5)
        first, *rows = self.log.read_text().splitlines()
        self.assertEqual(first, "existing")
        self.assertEqual(len(rows), 5)
        for row in rows:
            event = parse_ssh_line(row)
            self.assertFalse(event.success)
            self.assertEqual(event.source_ip, "192.0.2.15")
            self.assertEqual(event.username, "alice")
        self.assertFalse((self.root / "alerts.jsonl").exists())

    def test_rejects_external_log(self):
        other = self.parent / "other.log"
        other.touch(mode=0o600)
        self.replace_setting(str(self.log), str(other))
        with self.assertRaises(ValueError):
            simulate_ssh(self.root)
        self.assertEqual(other.read_bytes(), b"")
        self.assertEqual(self.log.read_bytes(), b"")

    def test_rejects_links(self):
        other = self.parent / "other.log"
        self.log.rename(other)
        for link in (self.log.symlink_to, self.log.hardlink_to):
            with self.subTest(link=link):
                link(other)
                with self.assertRaises((ValueError, OSError)):
                    simulate_ssh(self.root)
                self.assertEqual(other.read_bytes(), b"")
                self.log.unlink()

    def test_rejects_incomplete_line(self):
        self.log.write_bytes(b"unfinished")
        with self.assertRaises(ValueError):
            simulate_ssh(self.root)
        self.assertEqual(self.log.read_bytes(), b"unfinished")

    def test_rejects_oversized_burst_before_writing(self):
        self.replace_setting("threshold = 3", "threshold = 1000000")
        with self.assertRaises(ValueError):
            simulate_ssh(self.root)
        self.assertEqual(self.log.read_bytes(), b"")

    def test_missing_log_is_not_recreated(self):
        self.log.unlink()
        with self.assertRaises(FileNotFoundError):
            simulate_ssh(self.root)
        self.assertFalse(self.log.exists())

    def test_cli_with_running_agent(self):
        subprocess.run(["make", "native"], cwd=PROJECT, check=True, timeout=30)
        self.replace_setting("interval_seconds = 2", "interval_seconds = 1")
        self.replace_setting('log_level = "INFO"', 'log_level = "DEBUG"')
        output = self.root / "events.jsonl"
        command = [sys.executable, "-B", "-m", "hids", "--config", self.config,
                   "--baseline", self.root / "baseline.json"]

        def wait_cycle(agent):
            deadline = time.monotonic() + 10
            while True:
                timeout = max(0, deadline - time.monotonic())
                self.assertTrue(select.select([agent.stderr], [], [], timeout)[0])
                line = agent.stderr.readline().decode()
                self.assertTrue(line, "Агент завершился раньше времени")
                if "Конец цикла проверок" in line:
                    return

        with output.open("wb") as stream, subprocess.Popen(
            command, cwd=PROJECT, stdout=stream, stderr=subprocess.PIPE, bufsize=0
        ) as agent:
            try:
                wait_cycle(agent)
                subprocess.run(
                    [sys.executable, "-B", "-m", "scripts.simulate_ssh"],
                    env={**os.environ, "HIDS_LAB": str(self.root)}, cwd=PROJECT,
                    capture_output=True, check=True, timeout=5,
                )
                wait_cycle(agent)
                wait_cycle(agent)
                agent.terminate()
                self.assertEqual(agent.wait(timeout=5), 0)
            finally:
                if agent.poll() is None:
                    agent.kill()

        for path in (output, self.root / "alerts.jsonl"):
            events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
            alert, = [e for e in events if e["source"] == "logs"]
            self.assertEqual(alert["event_type"], "ssh_failed_logins")
            self.assertEqual(alert["severity"], "HIGH")
            self.assertEqual(alert["details"]["attempts"], 3)
            self.assertEqual(alert["details"]["source_ip"], "192.0.2.15")
