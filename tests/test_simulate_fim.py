import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from scripts.setup_lab import create_lab
from scripts.simulate_fim import simulate_fim


PROJECT = Path(__file__).resolve().parents[1]


class FimDemoTests(unittest.TestCase):
    def setUp(self):
        self.parent = Path(self.enterContext(TemporaryDirectory()))
        with patch("scripts.setup_lab.list_tcp4_sockets", return_value=[]):
            self.root = create_lab(self.parent)
        self.watched = self.root / "watched"
        self.settings = self.watched / "settings.conf"
        self.users = self.watched / "users.txt"
        self.extra = self.watched / "unknown.txt"

    def test_cli_and_agent_report_all_three_changes(self):
        subprocess.run(["make", "native"], cwd=PROJECT, check=True, timeout=30)
        baseline = self.root / "baseline.json"
        saved = baseline.read_bytes()
        subprocess.run(
            [sys.executable, "-B", "-m", "scripts.simulate_fim"], cwd=PROJECT,
            env={**os.environ, "HIDS_LAB": str(self.root)}, check=True, capture_output=True,
            timeout=10,
        )
        self.assertEqual(self.settings.read_bytes(), b"debug=true\n")
        self.assertEqual(self.extra.read_bytes(), b"unexpected content\n")
        self.assertFalse(self.users.exists())
        self.assertFalse((self.root / "alerts.jsonl").exists())
        result = subprocess.run(
            [sys.executable, "-B", "-m", "hids", "--config", self.root / "hids.toml",
             "--baseline", baseline, "--once"], cwd=PROJECT, capture_output=True,
            text=True, timeout=10, check=True,
        )
        self.assertEqual(baseline.read_bytes(), saved)
        journal = (self.root / "alerts.jsonl").read_text(encoding="utf-8")
        for output in (result.stdout, journal):
            events = [json.loads(line) for line in output.splitlines()]
            self.assertCountEqual(
                [(e["event_type"], e["details"]["path"], e["severity"])
                 for e in events if e["source"] == "fim"],
                [("file_modified", str(self.settings), "HIGH"),
                 ("file_created", str(self.extra), "LOW"),
                 ("file_deleted", str(self.users), "HIGH")],
            )

    def test_repeat_refused_without_changes(self):
        simulate_fim(self.root)
        before = {p: p.read_bytes() for p in self.watched.iterdir()}
        with self.assertRaises(ValueError):
            simulate_fim(self.root)
        self.assertEqual(before, {p: p.read_bytes() for p in self.watched.iterdir()})

    def test_existing_extra_is_preserved(self):
        self.extra.write_bytes(b"keep")
        with self.assertRaises(ValueError):
            simulate_fim(self.root)
        self.assertEqual(self.extra.read_bytes(), b"keep")
        self.assertTrue(self.users.exists())
        self.assertEqual(self.settings.read_bytes(), b"debug=false\n")

    def test_changed_users_file_is_preserved(self):
        self.users.write_bytes(b"keep")
        with self.assertRaises(ValueError):
            simulate_fim(self.root)
        self.assertEqual(self.users.read_bytes(), b"keep")
        self.assertFalse(self.extra.exists())
        self.assertEqual(self.settings.read_bytes(), b"debug=false\n")

    def test_refuses_linked_originals(self):
        target = self.parent / "outside"
        self.users.rename(target)
        for link in (self.users.symlink_to, self.users.hardlink_to):
            with self.subTest(link=link):
                link(target)
                with self.assertRaises(ValueError):
                    simulate_fim(self.root)
                self.assertTrue(self.users.exists())
                self.assertFalse(self.extra.exists())
                self.users.unlink()
        self.assertEqual(target.read_bytes(), b"alice\nbob\n")

    def test_refuses_redirected_directory(self):
        target = self.parent / "outside"
        self.watched.rename(target)
        self.watched.symlink_to(target)
        with self.assertRaises(OSError):
            simulate_fim(self.root)
        self.assertTrue(self.users.exists())
        self.assertFalse(self.extra.exists())

    def test_refuses_foreign_baseline(self):
        with patch("scripts.setup_lab.list_tcp4_sockets", return_value=[]):
            other = create_lab(self.parent)
        (self.root / "baseline.json").write_bytes((other / "baseline.json").read_bytes())
        with self.assertRaises(ValueError):
            simulate_fim(self.root)
        self.assertTrue(self.users.exists())
        self.assertFalse(self.extra.exists())
