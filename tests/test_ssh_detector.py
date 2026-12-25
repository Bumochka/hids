import unittest
from datetime import datetime
from pathlib import Path

from hids.config import LogsConfig
from hids.events import Severity
from hids.logs.detector import SSHFailureDetector
from hids.logs.ssh import parse_ssh_line, parse_timestamp


class SSHFailureDetectorTests(unittest.TestCase):
    def setUp(self):
        self.detector = SSHFailureDetector(LogsConfig(Path("/tmp/auth.log"), 3, 60))

    def attempt(self, time, ip="192.0.2.1", result="Failed", user="alice"):
        line = (
            f"2026-01-01T{time}Z ubuntu sshd[42]: {result} password for "
            f"{user} from {ip} port 2222 ssh2"
        )
        event = parse_ssh_line(line)
        self.assertIsNotNone(event)
        return self.detector.process(event)

    def test_threshold_and_suppression(self):
        self.assertIsNone(self.attempt("10:00:00"))
        self.assertIsNone(self.attempt("10:00:10", user="invalid user guest"))
        alert = self.attempt("10:00:59", user="bob")
        self.assertEqual(alert.source, "logs")
        self.assertEqual(alert.event_type, "ssh_failed_logins")
        self.assertEqual(alert.severity, Severity.HIGH)
        self.assertEqual(alert.details["source_ip"], "192.0.2.1")
        self.assertEqual(alert.details["username"], "bob")
        self.assertEqual(alert.details["attempts"], 3)
        self.assertEqual(alert.details["window_seconds"], 60)
        self.assertIsNone(self.attempt("10:00:59"))

    def test_exact_boundary_and_rearming(self):
        self.attempt("10:00:00")
        self.attempt("10:00:30")
        self.assertIsNone(self.attempt("10:01:00"))
        self.assertIsNotNone(self.attempt("10:01:01"))
        self.assertIsNotNone(self.attempt("10:01:30"))

    def test_ips_are_independent(self):
        for _ in range(2):
            self.assertIsNone(self.attempt("10:00:00"))
            self.assertIsNone(self.attempt("10:00:00", ip="2001:db8::1"))
        self.assertIsNotNone(self.attempt("10:00:00"))
        self.assertIsNotNone(self.attempt("10:00:00", ip="2001:db8::1"))

    def test_success_neither_counts_nor_resets(self):
        self.attempt("10:00:00")
        self.attempt("10:00:01")
        self.assertIsNone(self.attempt("10:00:02", result="Accepted"))
        self.assertIsNotNone(self.attempt("10:00:03"))

    def test_success_advances_window_and_stale_records_are_ignored(self):
        self.attempt("10:00:00")
        self.attempt("10:00:01")
        self.attempt("10:05:00", result="Accepted")
        self.assertIsNone(self.attempt("10:00:02"))
        self.assertIsNone(self.attempt("10:05:01"))
        self.assertIsNone(self.attempt("10:05:02"))

    def test_late_record_expires_in_timestamp_order(self):
        self.attempt("10:00:30")
        self.attempt("10:00:15")
        self.assertIsNotNone(self.attempt("10:00:40"))
        self.assertIsNotNone(self.attempt("10:01:15"))

    def test_syslog_publickey_and_threshold_one(self):
        detector = SSHFailureDetector(LogsConfig(Path("/tmp/auth.log"), threshold=1))
        line = "Dec  5 10:00:00 host sshd[1]: Failed publickey for test from ::1 port 22 ssh2"
        alert = detector.process(parse_ssh_line(line))
        self.assertEqual(alert.details["log_timestamp"], "Dec  5 10:00:00")

    def test_syslog_year_rollover(self):
        reference = datetime(2026, 1, 1)
        before = parse_timestamp("Dec 31 23:59:59", reference=reference)
        after = parse_timestamp("Jan  1 00:00:00", reference=reference)
        self.assertEqual(before.year, 2025)
        self.assertEqual(after.year, 2026)
        self.assertEqual(after.timestamp() - before.timestamp(), 1)

    def test_iso_offsets_represent_the_same_instant(self):
        reference = datetime(2026, 1, 1)
        first = parse_timestamp("2026-01-01T12:00:00+03:00", reference=reference)
        second = parse_timestamp("2026-01-01T09:00:00Z", reference=reference)
        self.assertEqual(first, second)
