import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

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
        calls = Mock()
        with patch.object(runner, "run_once", calls.check), patch.object(
            runner._stop, "wait", calls.wait
        ):
            calls.wait.side_effect = [False, True]
            calls.check.side_effect = [False, True]
            runner.run()
        self.assertEqual(calls.mock_calls, [call.check(), call.wait(7), call.check(), call.wait(7)])

    def test_stop_before_start(self):
        check = Mock()
        runner = AgentRunner(AgentConfig(1), {"test": check}, self.received.append)
        runner.stop()
        runner.run()
        check.assert_not_called()


class CommandLineTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", "-m", "hids", "--once", *args],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            timeout=5,
        )

    def test_once_without_detectors(self):
        result = self.run_cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Детекторы не подключены", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_config_error(self):
        result = self.run_cli("--config", "config")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Ошибка конфигурации", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
