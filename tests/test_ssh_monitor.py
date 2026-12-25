import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from hids.config import AgentConfig, LogsConfig
from hids.logs.monitor import SSHMonitor
from hids.runner import AgentRunner


FAILURE = "Jan  1 10:00:00 host sshd[42]: Failed password for alice from 192.0.2.1 port 2222 ssh2\n"


class SSHMonitorTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.path = self.root / "auth.log"
        self.path.touch()
        logs = LogsConfig(self.path, threshold=2)
        self.monitor = SSHMonitor(logs)
        self.events = []
        self.runner = AgentRunner(
            AgentConfig(1, logs=logs), {"logs": self.monitor.check}, self.events.append
        )

    def append(self, text):
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(text)

    def test_history_skipped_and_window_preserved_between_cycles(self):
        self.append(FAILURE * 2)
        self.assertTrue(self.runner.run_once())
        self.append("unrelated\n" + FAILURE + FAILURE.replace("Failed", "Accepted"))
        self.assertTrue(self.runner.run_once())
        self.assertEqual(self.events, [])
        self.append(FAILURE.replace("10:00:00", "10:00:10"))
        self.assertTrue(self.runner.run_once())
        self.assertTrue(self.runner.run_once())
        self.assertEqual([e.event_type for e in self.events], ["ssh_failed_logins"])
        self.assertEqual(self.events[0].details["attempts"], 2)

    def test_read_failure_isolated_and_retry_keeps_state(self):
        self.assertTrue(self.runner.run_once())
        self.append(FAILURE)
        self.assertTrue(self.runner.run_once())
        old = self.path.rename(self.root / "old")
        calls = []
        self.runner.checks["other"] = lambda: calls.append("ran") or []
        with self.assertLogs("hids.runner", level="ERROR") as logs:
            self.assertFalse(self.runner.run_once())
        self.assertNotIn("Traceback", logs.output[0])
        self.assertEqual(calls, ["ran"])
        old.rename(self.path)
        self.append(FAILURE)
        self.assertTrue(self.runner.run_once())
        self.assertEqual(len(self.events), 1)

    def test_multiple_alerts_in_one_batch(self):
        self.runner.run_once()
        self.append(FAILURE * 3 + FAILURE.replace("192.0.2.1", "192.0.2.2") * 2)
        self.assertTrue(self.runner.run_once())
        self.assertEqual([e.details["source_ip"] for e in self.events],
                         ["192.0.2.1", "192.0.2.2"])

    def run_cli(self):
        config = self.root / "agent.toml"
        config.write_text(
            f'[agent]\ninterval_seconds = 1\n[logs]\nauth_log = "{self.path}"\n',
            encoding="utf-8",
        )
        return subprocess.run(
            [sys.executable, "-B", "-m", "hids", "--config", config, "--once"],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True, text=True, timeout=5,
        )

    def test_cli_logs_only_without_baseline(self):
        self.append(FAILURE * 5)
        result = self.run_cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Начато наблюдение", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_cli_missing_journal(self):
        self.path.unlink()
        result = self.run_cli()
        self.assertEqual(result.returncode, 1)
        self.assertIn(str(self.path), result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.stdout, "")
