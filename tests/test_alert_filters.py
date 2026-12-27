import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from hids.alerts.filters import SeverityFilter
from hids.alerts.writer import JsonlAlertWriter
from hids.config import AlertsConfig, validate_config
from hids.events import SecurityEvent, Severity


def event_at(level: Severity) -> SecurityEvent:
    return SecurityEvent(source="test", event_type="sample", severity=level, message="Проверка")


class SeverityFilterTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "alerts.jsonl"

    def test_all_thresholds_including_equality(self):
        # Keep expectations independent of the order used by the implementation.
        levels = (Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
        self.assertEqual(set(levels), set(Severity))
        for index, threshold in enumerate(levels):
            gate = SeverityFilter(AlertsConfig(self.path, min_severity=threshold))
            for level in levels:
                with self.subTest(threshold=threshold, level=level):
                    self.assertIs(gate.allows(event_at(level)), level in levels[index:])

    def test_default_accepts_every_severity_without_writing(self):
        gate = SeverityFilter(AlertsConfig(self.path))
        for level in Severity:
            self.assertTrue(gate.allows(event_at(level)))
        self.assertFalse(self.path.exists())

    def test_diagnostic_level_does_not_change_threshold(self):
        for log_level in ("DEBUG", "CRITICAL"):
            config = validate_config({
                "agent": {"interval_seconds": 1, "log_level": log_level},
                "alerts": {"file": str(self.path), "min_severity": "MEDIUM"},
            })
            gate = SeverityFilter(config.alerts)
            self.assertFalse(gate.allows(event_at(Severity.LOW)))
            self.assertTrue(gate.allows(event_at(Severity.MEDIUM)))

    def test_filter_before_writer_preserves_order_and_repeats(self):
        config = AlertsConfig(self.path, min_severity=Severity.HIGH)
        gate = SeverityFilter(config)
        writer = JsonlAlertWriter(config)
        high = event_at(Severity.HIGH)
        critical = event_at(Severity.CRITICAL)
        for event in (high, event_at(Severity.INFO), critical, high):
            if gate.allows(event):
                writer.write(event)
        rows = [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(rows, [high.to_dict(), critical.to_dict(), high.to_dict()])
