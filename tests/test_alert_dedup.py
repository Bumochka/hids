import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from hids.alerts.dedup import AlertDeduplicator
from hids.alerts.writer import JsonlAlertWriter
from hids.config import AlertsConfig
from hids.events import SecurityEvent, Severity


def event(**changes):
    fields = dict(source="fim", event_type="file_modified", severity=Severity.HIGH,
                  message="Изменён файл", details={"path": "/tmp/a", "new_sha256": "abc"})
    return SecurityEvent(**(fields | changes))


class AlertDedupTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.config = AlertsConfig(root / "alerts.jsonl", dedup_seconds=60)
        self.sent = []
        self.clock = Mock(return_value=100.0)
        self.dedup = AlertDeduplicator(self.config, self.sent.append, clock=self.clock)

    def test_disabled_bypasses_clock_and_sends_every_event(self):
        dedup = AlertDeduplicator(AlertsConfig(self.config.file), self.sent.append, clock=self.clock)
        for _ in range(2):
            self.assertTrue(dedup.emit_if_new(event()))
        self.assertEqual(len(self.sent), 2)
        self.clock.assert_not_called()

    def test_fixed_window_includes_exact_deadline_for_resend(self):
        self.assertTrue(self.dedup.emit_if_new(event()))
        self.clock.return_value = 159.99
        self.assertFalse(self.dedup.emit_if_new(event()))
        self.clock.return_value = 160.0
        self.assertTrue(self.dedup.emit_if_new(event()))
        self.assertFalse(self.dedup.emit_if_new(event()))
        self.assertEqual(len(self.sent), 2)

    def test_details_order_and_creation_time_are_ignored(self):
        self.dedup.emit_if_new(event())
        reordered = event(details={"new_sha256": "abc", "path": "/tmp/a"})
        self.assertFalse(self.dedup.emit_if_new(reordered))

    def test_changes_are_distinct(self):
        for changes in ({}, {"source": "other"}, {"event_type": "file_created"},
                        {"severity": Severity.CRITICAL}, {"message": "Другое сообщение"},
                        {"details": {"path": "/tmp/a", "new_sha256": "xyz"}},
                        {"details": {"value": True}}, {"details": {"value": 1}}):
            with self.subTest(changes=changes):
                self.assertTrue(self.dedup.emit_if_new(event(**changes)))

    def test_new_log_timestamp_is_a_new_observation(self):
        for timestamp in ("10:00:00", "10:00:01"):
            alert = event(source="logs", event_type="ssh_failed_logins",
                          details={"source_ip": "192.0.2.1", "log_timestamp": timestamp})
            self.assertTrue(self.dedup.emit_if_new(alert))

    def test_failed_delivery_can_be_retried_immediately(self):
        emit = Mock(side_effect=[OSError("disk full"), None])
        dedup = AlertDeduplicator(self.config, emit, clock=self.clock)
        with self.assertRaises(OSError):
            dedup.emit_if_new(event())
        self.assertTrue(dedup.emit_if_new(event()))
        self.assertFalse(dedup.emit_if_new(event()))
        self.assertEqual(emit.call_count, 2)

    def test_entries_expire_independently(self):
        self.dedup.emit_if_new(event())
        self.clock.return_value = 130
        self.dedup.emit_if_new(event(source="other"))
        self.clock.return_value = 160
        self.assertTrue(self.dedup.emit_if_new(event()))
        self.assertFalse(self.dedup.emit_if_new(event(source="other")))

    @patch("hids.alerts.dedup._MAX_ENTRIES", 2)
    def test_cache_evicts_oldest_first(self):
        for source in ("one", "two", "three"):
            self.dedup.emit_if_new(event(source=source))
        self.assertFalse(self.dedup.emit_if_new(event(source="two")))
        self.assertTrue(self.dedup.emit_if_new(event(source="one")))

    def test_jsonl_writer_receives_only_accepted_events(self):
        writer = JsonlAlertWriter(self.config)
        dedup = AlertDeduplicator(self.config, writer.write, clock=self.clock)
        first = event()
        dedup.emit_if_new(first)
        dedup.emit_if_new(event())
        self.assertEqual(json.loads(self.config.file.read_bytes()), first.to_dict())
