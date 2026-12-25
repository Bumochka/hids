import json
import unittest
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime

from hids.events import SecurityEvent, Severity


class SecurityEventTests(unittest.TestCase):
    def setUp(self):
        self.fields = {
            "source": "ports",
            "event_type": "port_opened",
            "severity": Severity.MEDIUM,
            "message": "Открыт TCP-порт",
        }

    def test_creation_time_is_utc(self):
        before = datetime.now(UTC)
        event = SecurityEvent(**self.fields)
        self.assertIs(event.timestamp.tzinfo, UTC)
        self.assertLessEqual(before, event.timestamp)
        self.assertLessEqual(event.timestamp, datetime.now(UTC))
        self.assertEqual(event.details, {})

    def test_json_representation(self):
        details = {"port": 8080, "local": True, "protocol": "tcp"}
        event = SecurityEvent(**self.fields, details=details)
        data = json.loads(json.dumps(event.to_dict()))
        self.assertTrue(data["timestamp"].endswith("Z"))
        self.assertEqual(datetime.fromisoformat(data.pop("timestamp")), event.timestamp)
        self.assertEqual(data, {**self.fields, "severity": "MEDIUM", "details": details})

    def test_snapshot_is_immutable(self):
        details = {"port": 8080}
        event = SecurityEvent(**self.fields, details=details)
        details.clear()
        event.to_dict()["details"].clear()
        self.assertEqual(event.details["port"], 8080)
        with self.assertRaises(TypeError):
            event.details["port"] = 80
        with self.assertRaises(FrozenInstanceError):
            event.message = "changed"

    def test_required_text(self):
        for name in ("source", "event_type", "message"):
            for value in ("", "  ", None):
                with self.subTest(name=name, value=value):
                    with self.assertRaisesRegex(ValueError, name):
                        SecurityEvent(**{**self.fields, name: value})

    def test_severity_requires_enum(self):
        for level in Severity:
            event = SecurityEvent(**{**self.fields, "severity": level})
            self.assertEqual(event.to_dict()["severity"], level.value)
        with self.assertRaisesRegex(TypeError, "severity"):
            SecurityEvent(**{**self.fields, "severity": "WARNING"})

    def test_invalid_details(self):
        for details in ([], {"ports": [80]}, {"nested": {}}, {"port": None}):
            with self.subTest(details=details):
                with self.assertRaisesRegex(TypeError, "details"):
                    SecurityEvent(**self.fields, details=details)
        with self.assertRaisesRegex(ValueError, "details"):
            SecurityEvent(**self.fields, details={" ": 80})
