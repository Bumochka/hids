import json
import os
import select
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from hids.config import FimConfig
from hids.fim.monitor import FimMonitor


class FimIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.watched = self.root / "watched"
        self.watched.mkdir()
        self.file = self.watched / "a.txt"
        self.file.write_bytes(b"old")
        self.config = self.root / "test.toml"
        self.config.write_text(
            f'[agent]\ninterval_seconds = 1\n[fim]\ndirectories = ["{self.watched}"]\n',
            encoding="utf-8",
        )
        self.baseline = self.root / "state" / "baseline.json"

    def cli(self, mode="--once", expected=0, *, raw=False):
        result = subprocess.run(
            [sys.executable, "-B", "-m", "hids", "--config", self.config,
             "--baseline", self.baseline, mode],
            cwd=Path(__file__).resolve().parents[1],
            text=not raw, capture_output=True, timeout=5,
        )
        self.assertEqual(result.returncode, expected, result.stderr)
        self.assertNotIn(b"Traceback" if raw else "Traceback", result.stderr)
        return result

    def enable_alerts(self, path):
        with self.config.open("a", encoding="utf-8") as stream:
            stream.write(f'[alerts]\nfile = "{path}"\nmin_severity = "HIGH"\n')

    def test_cli_preserves_non_utf8_filename_in_utf8_json_lines(self):
        alerts = self.root / "alerts.jsonl"
        self.enable_alerts(alerts)
        name = "отчёт-".encode("utf-8") + b"\xff.txt"
        target = self.watched / os.fsdecode(name)
        target.touch()
        self.cli("--init-baseline")
        target.unlink()

        result = self.cli(raw=True)
        line = result.stdout.decode("utf-8")
        self.assertIn("отчёт-", line)
        self.assertTrue(line.endswith("\n"))
        event = json.loads(line)
        self.assertEqual(event["event_type"], "file_deleted")
        self.assertEqual(os.fsencode(event["details"]["path"]), os.fsencode(target))
        self.assertEqual(result.stdout, alerts.read_bytes())

    def test_alert_threshold_only_affects_jsonl(self):
        alerts = self.root / "logs" / "alerts.jsonl"
        self.enable_alerts(alerts)
        self.cli("--init-baseline")
        self.assertFalse(alerts.exists())
        self.file.write_bytes(b"edited")
        (self.watched / "new").touch()
        events = [json.loads(line) for line in self.cli().stdout.splitlines()]
        self.assertEqual([e["severity"] for e in events], ["HIGH", "LOW"])
        self.assertEqual(json.loads(alerts.read_bytes()), events[0])

    def test_alert_write_error_keeps_stdout_and_sets_exit_status(self):
        alerts = self.root / "alerts.jsonl"
        alerts.mkdir()
        self.enable_alerts(alerts)
        self.cli("--init-baseline")
        self.file.unlink()
        result = self.cli(expected=1)
        self.assertIn("Ошибка записи алерта", result.stderr)
        self.assertEqual(json.loads(result.stdout)["event_type"], "file_deleted")

    def test_alert_file_cannot_replace_baseline_or_config(self):
        original = self.config.read_bytes()
        for path in (self.config, self.baseline):
            with self.subTest(path=path):
                self.config.write_bytes(original)
                self.enable_alerts(path)
                self.assertIn("alerts.file", self.cli("--init-baseline", expected=2).stderr)
                self.assertFalse(self.baseline.exists())

    def test_cli_changes_and_unchanged_reference(self):
        other = self.watched / "b"
        other.touch()
        self.cli("--init-baseline")
        saved = self.baseline.read_bytes()
        self.assertEqual(self.cli().stdout, "")
        self.file.write_bytes(b"new")
        other.unlink()
        (self.watched / "c").touch()
        events = [json.loads(line) for line in self.cli().stdout.splitlines()]
        self.assertEqual([e["event_type"] for e in events],
                         ["file_modified", "file_deleted", "file_created"])
        self.assertTrue(all(e["source"] == "fim" for e in events))
        self.cli("--init-baseline", expected=1)
        self.assertEqual(self.baseline.read_bytes(), saved)

    def test_repeated_checks_use_startup_reference(self):
        self.cli("--init-baseline")
        monitor = FimMonitor(FimConfig(directories=(self.watched,)), self.baseline)
        self.assertEqual(list(monitor.check()), [])
        self.file.unlink()
        for _ in range(2):
            self.assertEqual([e.event_type for e in monitor.check()], ["file_deleted"])

    def test_continuous_runner_detects_second_change_and_stops(self):
        self.cli("--init-baseline")
        self.file.write_bytes(b"edited")
        with subprocess.Popen(
            [sys.executable, "-B", "-m", "hids", "--config", self.config,
             "--baseline", self.baseline],
            cwd=Path(__file__).resolve().parents[1],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as process:
            try:
                for expected in ("file_modified", "file_deleted"):
                    self.assertTrue(select.select([process.stdout], [], [], 5)[0])
                    event = json.loads(process.stdout.readline())
                    self.assertEqual(event["event_type"], expected)
                    if expected == "file_modified":
                        self.file.unlink()
                process.terminate()
                _, stderr = process.communicate(timeout=3)
                self.assertEqual(process.returncode, 0, stderr)
                self.assertIn(b"SIGTERM", stderr)
            finally:
                if process.poll() is None:
                    process.kill()

    def test_missing_and_invalid_baseline(self):
        self.assertIn("--init-baseline", self.cli(expected=1).stderr)
        self.assertFalse(self.baseline.exists())
        self.baseline.parent.mkdir()
        self.baseline.write_bytes(b"broken")
        self.cli(expected=1)
        self.assertEqual(self.baseline.read_bytes(), b"broken")

    def test_incomplete_initial_scan(self):
        self.watched.rename(self.root / "moved")
        self.cli("--init-baseline", expected=1)
        self.assertFalse(self.baseline.exists())

    def test_removed_scope_is_not_reported_as_deletion(self):
        self.cli("--init-baseline")
        self.config.write_text(
            f'[agent]\ninterval_seconds = 1\n[fim]\ndirectories = ["{self.root}/other"]\n',
            encoding="utf-8",
        )
        result = self.cli(expected=1)
        self.assertIn("вне текущей области", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_partial_scan_keeps_other_events(self):
        self.config.write_text(
            f'[agent]\ninterval_seconds = 1\n[fim]\nfiles = ["{self.file}"]\n'
            f'directories = ["{self.watched}"]\n', encoding="utf-8",
        )
        self.cli("--init-baseline")
        self.file.unlink()
        self.file.symlink_to(self.config)
        (self.watched / "new").touch()
        result = self.cli(expected=1)
        self.assertEqual(json.loads(result.stdout)["event_type"], "file_created")
        self.assertIn("частично", result.stderr)

    def test_rejects_baseline_in_watched_directory(self):
        self.baseline = self.watched / "baseline.json"
        self.cli("--init-baseline", expected=1)
        self.assertFalse(self.baseline.exists())
