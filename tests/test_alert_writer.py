import errno
import fcntl
import json
import os
import stat
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from hids.alerts.writer import JsonlAlertWriter
from hids.config import AlertsConfig
from hids.events import SecurityEvent, Severity


class AlertWriterTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.path = self.root / "alerts.jsonl"
        self.writer = JsonlAlertWriter(AlertsConfig(self.path))
        self.event = SecurityEvent(
            source="fim", event_type="file_modified", severity=Severity.HIGH,
            message="Изменён файл\nв каталоге", details={"path": "/tmp/тест", "size": 42},
        )

    def test_append_utf8_one_line_per_event(self):
        self.assertFalse(self.path.exists())
        self.writer.write(self.event)
        other = SecurityEvent(source="ports", event_type="listener", severity=Severity.MEDIUM,
                              message="Новая привязка")
        JsonlAlertWriter(AlertsConfig(self.path)).write(other)
        text = self.path.read_bytes().decode("utf-8")
        self.assertIn("Изменён файл", text)
        first, second, end = text.split("\n")
        self.assertEqual(end, "")
        self.assertEqual(json.loads(first), self.event.to_dict())
        self.assertEqual(json.loads(second), other.to_dict())

    def test_private_creation(self):
        path = self.root / "nested" / "журналы" / "alerts.jsonl"
        JsonlAlertWriter(AlertsConfig(path)).write(self.event)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)

    def test_rotation(self):
        self.writer.write(self.event)
        rotated = self.path.rename(self.root / "old.jsonl")
        self.writer.write(self.event)
        self.assertEqual(rotated.read_bytes(), self.path.read_bytes())

    def test_symlink_to_file(self):
        target = self.root / "target"
        target.touch(mode=0o600)
        self.path.symlink_to(target)
        with self.assertRaises(OSError):
            self.writer.write(self.event)
        self.assertEqual(target.read_bytes(), b"")

    def test_symlink_in_parent_path(self):
        link = self.root / "link"
        link.symlink_to(self.root)
        writer = JsonlAlertWriter(AlertsConfig(link / "new" / "out.jsonl"))
        with self.assertRaises(OSError):
            writer.write(self.event)
        self.assertFalse((self.root / "new").exists())

    def test_hard_link(self):
        self.path.touch(mode=0o600)
        (self.root / "alias").hardlink_to(self.path)
        with self.assertRaises(OSError) as exc:
            self.writer.write(self.event)
        self.assertEqual(exc.exception.errno, errno.EMLINK)
        self.assertEqual(self.path.read_bytes(), b"")

    def test_existing_permissions_unchanged(self):
        self.path.touch()
        self.path.chmod(0o644)
        with self.assertRaises(PermissionError):
            self.writer.write(self.event)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o644)
        self.assertEqual(self.path.read_bytes(), b"")

    def test_fifo_rejected(self):
        os.mkfifo(self.path, 0o600)
        with self.assertRaises(OSError):
            self.writer.write(self.event)

    def test_partial_last_record_is_preserved(self):
        self.path.touch(mode=0o600)
        self.path.write_bytes(b'{"source":')
        with self.assertRaises(OSError):
            self.writer.write(self.event)
        self.assertEqual(self.path.read_bytes(), b'{"source":')

    def test_short_writes_complete_record(self):
        write = os.write
        with patch("hids.alerts.writer.os.write", side_effect=lambda fd, buf: write(fd, buf[:7])):
            self.writer.write(self.event)
        self.assertEqual(json.loads(self.path.read_bytes()), self.event.to_dict())

    def test_write_failure_releases_lock(self):
        with patch("hids.alerts.writer.os.write", side_effect=OSError(errno.ENOSPC, "full")):
            with self.assertRaises(OSError) as exc:
                self.writer.write(self.event)
        self.assertEqual(exc.exception.errno, errno.ENOSPC)
        self.writer.write(self.event)

    def test_busy_file_fails_without_waiting(self):
        self.path.touch(mode=0o600)
        with self.path.open("rb") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                self.writer.write(self.event)
        self.assertEqual(self.path.read_bytes(), b"")
