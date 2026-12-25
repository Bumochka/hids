import select
import signal
import subprocess
import sys
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from hids.config import AgentConfig
from hids.events import SecurityEvent, Severity
from hids.runner import AgentRunner


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.event = SecurityEvent(
            source="test", event_type="sample", severity=Severity.INFO, message="test"
        )
        self.received = []

    def test_one_pass_delivers_events(self):
        check = Mock(return_value=[self.event])
        runner = AgentRunner(AgentConfig(10), {"test": check}, self.received.append)
        self.assertTrue(runner.run_once())
        check.assert_called_once_with()
        self.assertEqual(self.received, [self.event])

    def test_failed_checks_preserve_events_and_allow_next_check(self):
        def partial():
            yield self.event
            raise OSError("read failed")

        checks = {
            "broken": Mock(side_effect=PermissionError()),
            "partial": partial,
            "healthy": lambda: [self.event],
        }
        runner = AgentRunner(AgentConfig(10), checks, self.received.append)
        with self.assertLogs("hids.runner", level="ERROR") as logs:
            self.assertFalse(runner.run_once())
        self.assertIn("broken", logs.output[0])
        self.assertIn("partial", logs.output[1])
        self.assertEqual(self.received, [self.event, self.event])

    def test_event_handler_failure_is_not_hidden(self):
        runner = AgentRunner(
            AgentConfig(10), {"test": lambda: [self.event]}, Mock(side_effect=OSError())
        )
        with self.assertRaises(OSError):
            runner.run_once()

    def test_loop_runs_before_wait_and_stops_without_real_delay(self):
        runner = AgentRunner(AgentConfig(7), {}, self.received.append)
        with patch.object(runner, "run_once", side_effect=[False, True]) as check, patch(
            "hids.runner.time.monotonic", side_effect=[0, 7, 7, 8]
        ), patch("hids.runner.time.sleep", side_effect=lambda _: runner.stop()) as sleep:
            runner.run()
        self.assertEqual(check.call_count, 2)
        sleep.assert_called_once_with(0.25)

    def test_stop_finishes_current_detector_and_skips_next(self):
        def detector():
            runner.stop()
            yield self.event

        next_check = Mock()
        runner = AgentRunner(
            AgentConfig(10), {"first": detector, "next": next_check}, self.received.append
        )
        runner.run()
        self.assertEqual(self.received, [self.event])
        next_check.assert_not_called()

    def test_stop_before_start(self):
        check = Mock()
        runner = AgentRunner(AgentConfig(1), {"test": check}, self.received.append)
        runner.stop()
        runner.run()
        check.assert_not_called()


class CommandLineTests(unittest.TestCase):
    def test_shutdown_signals(self):
        directory = self.enterContext(TemporaryDirectory())
        config = Path(directory) / "signals.toml"
        config.write_text('[agent]\ninterval_seconds = 60\nlog_level = "DEBUG"\n', encoding="utf-8")
        for sig in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(signal=sig.name), subprocess.Popen(
                [sys.executable, "-B", "-m", "hids", "--config", str(config)],
                cwd=Path(__file__).resolve().parents[1],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ) as process:
                try:
                    startup = b""
                    deadline = time.monotonic() + 5
                    while "Конец цикла проверок".encode() not in startup:
                        remaining = max(0, deadline - time.monotonic())
                        self.assertTrue(select.select([process.stderr], [], [], remaining)[0])
                        chunk = process.stderr.read1(4096)
                        self.assertTrue(chunk, startup)
                        startup += chunk
                    process.send_signal(sig)
                    stdout, stderr = process.communicate(timeout=3)
                finally:
                    if process.poll() is None:
                        process.kill()
                self.assertEqual(process.returncode, 0, stderr)
                self.assertIn(sig.name.encode(), stderr)
                self.assertNotIn(b"Traceback", stderr)
                self.assertEqual(stdout, b"")

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", "-m", "hids", "--once", *args],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            timeout=5,
        )

    def test_once_without_detectors(self):
        directory = self.enterContext(TemporaryDirectory())
        config = Path(directory) / "agent.toml"
        config.write_text("[agent]\ninterval_seconds = 10\n", encoding="utf-8")
        result = self.run_cli("--config", str(config))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Детекторы не подключены", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_config_error(self):
        result = self.run_cli("--config", "config")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Ошибка конфигурации", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
