import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from hids.config import AgentConfig, ProcessesConfig
from hids.native import ProcessStatus
from hids.processes.monitor import ProcessMonitor
from hids.runner import AgentRunner


class ProcessMonitorTests(unittest.TestCase):
    def setUp(self):
        config = ProcessesConfig(("sleep",))
        self.events = []
        self.runner = AgentRunner(
            AgentConfig(1, processes=config),
            {"processes": ProcessMonitor(config).check},
            self.events.append,
        )

    @patch("hids.processes.monitor.list_processes")
    def test_scan_failure_preserves_history_and_recovers(self, scan):
        first = ProcessStatus(pid=42, name=b"sleep", state=b"S")
        second = ProcessStatus(pid=43, name=b"sleep", state=b"S")
        scan.side_effect = [[first], PermissionError("/proc"), [first, second]]
        self.assertTrue(self.runner.run_once())
        with self.assertLogs("hids.runner", level="ERROR") as logs:
            self.assertFalse(self.runner.run_once())
        self.assertIn("Ошибка проверки processes", logs.output[0])
        self.assertTrue(self.runner.run_once())
        self.assertEqual([event.details["pid"] for event in self.events], [42, 43])

    @patch("hids.native._load_library")
    def test_library_errors_are_actionable(self, load):
        for error in (FileNotFoundError(), AttributeError(), RuntimeError()):
            load.side_effect = error
            with self.subTest(error=error), self.assertLogs("hids.runner", level="ERROR") as logs:
                self.assertFalse(self.runner.run_once())
                self.assertIn("make native", logs.output[0])
                self.assertNotIn("Traceback", logs.output[0])
        self.assertEqual(self.events, [])

    def test_process_only_cli_once(self):
        root = Path(__file__).resolve().parents[1]
        subprocess.run(["make", "native"], cwd=root, check=True, timeout=30)
        config = Path(self.enterContext(TemporaryDirectory())) / "agent.toml"
        config.write_text(
            '[agent]\ninterval_seconds = 1\n[processes]\nwatch_names = ["sleep"]\n',
            encoding="utf-8",
        )
        with subprocess.Popen(["sleep", "30"]) as child:
            try:
                result = subprocess.run(
                    [sys.executable, "-B", "-m", "hids", "--config", str(config), "--once"],
                    cwd=root, capture_output=True, text=True, timeout=10,
                )
            finally:
                child.terminate()
        self.assertEqual(result.returncode, 0, result.stderr)
        events = [json.loads(line) for line in result.stdout.splitlines()]
        match, = [e for e in events if e["details"]["pid"] == child.pid]
        self.assertEqual(match["event_type"], "watched_process_detected")
        self.assertEqual(match["source"], "processes")
