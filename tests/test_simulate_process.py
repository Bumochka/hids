import json
import os
import re
import select
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from scripts.setup_lab import create_lab
from scripts.simulate_process import simulate_process


PROJECT = Path(__file__).resolve().parents[1]


class ProcessDemoTests(unittest.TestCase):
    def setUp(self):
        parent = Path(self.enterContext(TemporaryDirectory()))
        with patch("scripts.setup_lab.list_tcp4_sockets", return_value=[]):
            self.root = create_lab(parent)
        self.command = [sys.executable, "-B", "-m", "scripts.simulate_process"]

    def test_child_identity_and_cleanup_on_exception(self):
        before = set(self.root.iterdir())
        with self.assertRaisesRegex(RuntimeError, "test interruption"):
            with simulate_process(self.root) as child:
                status = Path(f"/proc/{child.pid}/status").read_text()
                self.assertIn(f"Name:\t{self.root.name}\n", status)
                self.assertIn(f"PPid:\t{os.getpid()}\n", status)
                raise RuntimeError("test interruption")
        self.assertIsNotNone(child.returncode)
        self.assertEqual(set(self.root.iterdir()), before)

    def test_invalid_duration(self):
        for duration in (0, -1, 301, True, 1.5):
            with self.subTest(duration=duration), self.assertRaises(ValueError):
                with simulate_process(self.root, duration):
                    self.fail("Unexpected child")

    def test_rejects_foreign_process_name(self):
        path = self.root / "hids.toml"
        text = path.read_text(encoding="utf-8").replace(
            f'watch_names = ["{self.root.name}"]', 'watch_names = ["other"]'
        )
        path.write_text(text, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "watch_names"):
            with simulate_process(self.root):
                self.fail("Unexpected child")

    def test_cli_duration_and_explicit_lab(self):
        before = set(self.root.iterdir())
        result = subprocess.run(
            self.command + ["--lab", self.root, "--duration", "1"],
            cwd=PROJECT, capture_output=True, text=True, timeout=6, check=True,
        )
        self.assertIn(self.root.name, result.stdout)
        self.assertEqual(set(self.root.iterdir()), before)

    def test_agent_observes_child_and_sigterm_cleans_up(self):
        subprocess.run(["make", "native"], cwd=PROJECT, check=True, timeout=30)
        with subprocess.Popen(
            self.command + ["--duration", "30"], cwd=PROJECT,
            env={**os.environ, "HIDS_LAB": str(self.root)},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as demo:
            try:
                self.assertTrue(select.select([demo.stdout], [], [], 5)[0])
                line = demo.stdout.readline()
                pid = int(re.search(r"\bPID=(\d+)", line)[1])
                self.assertFalse((self.root / "alerts.jsonl").exists())
                result = subprocess.run(
                    [sys.executable, "-B", "-m", "hids", "--config", self.root / "hids.toml",
                     "--baseline", self.root / "baseline.json", "--once"],
                    cwd=PROJECT, text=True, capture_output=True, check=True, timeout=10,
                )
                self.assertIsNone(demo.poll())
            finally:
                demo.terminate()
                _, stderr = demo.communicate(timeout=5)
        self.assertEqual(demo.returncode, 143, stderr)
        self.assertFalse(Path(f"/proc/{pid}").exists())
        self.assertEqual(list(self.root.rglob(self.root.name)), [])
        journal = (self.root / "alerts.jsonl").read_text(encoding="utf-8")
        for output in (result.stdout, journal):
            events = [json.loads(line) for line in output.splitlines()]
            self.assertFalse(any(e["source"] == "fim" for e in events))
            event, = [e for e in events if e["source"] == "processes"]
            self.assertEqual(event["event_type"], "watched_process_detected")
            self.assertEqual(event["severity"], "INFO")
            self.assertEqual(event["details"]["name"], self.root.name)
            self.assertEqual(event["details"]["pid"], pid)
            self.assertEqual(event["details"]["ppid"], demo.pid)
