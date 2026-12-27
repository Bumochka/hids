import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from hids.alerts.manager import AlertManager
from hids.config import AgentConfig, AlertsConfig
from hids.events import SecurityEvent, Severity
from hids.runner import AgentRunner


class AlertManagerTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.path = root / "alerts.jsonl"
        self.config = AlertsConfig(self.path, Severity.HIGH, 60)
        self.low = SecurityEvent(source="fim", event_type="file_created",
                                 severity=Severity.LOW, message="Создан файл")
        self.high = SecurityEvent(source="fim", event_type="file_modified",
                                  severity=Severity.HIGH, message="Изменён файл")

    def test_only_accepted_events_create_file(self):
        manager = AlertManager(self.config)
        self.assertFalse(manager.handle(self.low))
        self.assertFalse(self.path.exists())
        self.assertTrue(manager.handle(self.high))
        self.assertFalse(manager.handle(self.high))
        self.assertEqual(json.loads(self.path.read_bytes()), self.high.to_dict())

    def test_history_spans_cycles_without_filtering_callback(self):
        received = []
        runner = AgentRunner(AgentConfig(1, alerts=self.config),
                             {"fim": lambda: [self.low, self.high]}, received.append)
        self.assertTrue(runner.run_once())
        self.assertTrue(runner.run_once())
        self.assertEqual(received, [self.low, self.high] * 2)
        self.assertEqual(json.loads(self.path.read_bytes()), self.high.to_dict())

    def test_write_failure_allows_next_check_and_recovery(self):
        self.path.mkdir()
        received = []
        checks = {"first": lambda: [self.high, self.low], "second": lambda: [self.low]}
        runner = AgentRunner(AgentConfig(1, alerts=self.config), checks, received.append)
        with self.assertLogs("hids.runner", level="ERROR") as logs:
            self.assertFalse(runner.run_once())
        self.assertIn(str(self.path), logs.output[0])
        self.assertEqual(received, [self.high, self.low, self.low])
        self.path.rmdir()
        self.assertTrue(runner.run_once())
        self.assertEqual(json.loads(self.path.read_bytes()), self.high.to_dict())
