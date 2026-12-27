import io
import json
import subprocess
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from scripts.run_demo import run_demo, verify_alerts
from scripts.setup_lab import create_lab


class DemoTests(unittest.TestCase):
    def setUp(self):
        self.parent = Path(self.enterContext(TemporaryDirectory()))
        self.output = self.enterContext(redirect_stdout(io.StringIO()))

    def test_all_monitors_in_a_fresh_lab_on_each_run(self):
        subprocess.run(["make", "native"], cwd=Path(__file__).resolve().parents[1],
                       check=True, timeout=30)
        with patch("scripts.run_demo.create_lab", side_effect=lambda: create_lab(self.parent)):
            run_demo()
            run_demo()
        labs = list(self.parent.iterdir())
        self.assertEqual(len(labs), 2)
        self.assertEqual(self.output.getvalue().count("Подтверждено событий: 6/6"), 2)
        for root in labs:
            lines = (root / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
            kinds = {json.loads(line)["event_type"] for line in lines}
            self.assertTrue({"file_created", "file_modified", "file_deleted",
                             "ssh_failed_logins", "watched_process_detected",
                             "unexpected_tcp_listener"} <= kinds)
            self.assertFalse(list(root.rglob(root.name)))

    def test_unrelated_port_cannot_replace_expected_listener(self):
        journal = self.parent / "alerts.jsonl"
        journal.write_text(json.dumps({
            "event_type": "unexpected_tcp_listener",
            "details": {"local_address": "127.0.0.1", "local_port": 9001},
        }), encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "unexpected_tcp_listener"):
            verify_alerts(journal, {"unexpected_tcp_listener": {
                "local_address": "127.0.0.1", "local_port": 9000,
            }})

    def test_failed_initial_scan_leaves_lab_untouched(self):
        with patch("scripts.setup_lab.list_tcp4_sockets", return_value=[]):
            root = create_lab(self.parent)
        with patch("scripts.run_demo.create_lab", return_value=root), \
                patch("scripts.run_demo.AgentRunner.run_once", return_value=False):
            with self.assertRaisesRegex(RuntimeError, "Первичный обход"):
                run_demo()
        self.assertEqual((root / "auth.log").read_bytes(), b"")
        self.assertEqual((root / "watched/settings.conf").read_bytes(), b"debug=false\n")

    def test_failed_second_scan_reports_failure_and_removes_staging(self):
        with patch("scripts.setup_lab.list_tcp4_sockets", return_value=[]):
            root = create_lab(self.parent)
        with patch("scripts.run_demo.create_lab", return_value=root), \
                patch("scripts.run_demo.AgentRunner.run_once", side_effect=[True, False]):
            with self.assertRaisesRegex(RuntimeError, "после симуляции"):
                run_demo()
        self.assertFalse(list(root.rglob(root.name)))
        self.assertNotIn("6/6", self.output.getvalue())
