import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from tempfile import TemporaryDirectory

from hids.logs.reader import LogReader
from hids.logs.ssh import SSHAuthEvent, parse_ssh_line


LINE = "Dec  5 14:32:10 ubuntu sshd[2451]: Failed password for admin from 192.0.2.15 port 54321 ssh2"


class SSHParserTests(unittest.TestCase):
    def test_failed_password(self):
        event = parse_ssh_line(LINE)
        self.assertEqual(event, SSHAuthEvent(
            timestamp="Dec  5 14:32:10", hostname="ubuntu", pid=2451,
            success=False, method="password", username="admin", invalid_user=False,
            source_ip="192.0.2.15", source_port=54321,
        ))
        with self.assertRaises(FrozenInstanceError):
            event.success = True

    def test_invalid_user_and_preauth(self):
        line = LINE.replace("admin", "invalid user test-user") + " [preauth]\r\n"
        event = parse_ssh_line(line)
        self.assertTrue(event.invalid_user)
        self.assertEqual(event.username, "test-user")
        self.assertFalse(event.success)

    def test_accepted_password_iso_timestamp(self):
        stamp = "2026-01-02T03:04:05.123456+03:00"
        line = LINE.replace("Dec  5 14:32:10", stamp).replace("Failed", "Accepted")
        event = parse_ssh_line(line)
        self.assertTrue(event.success)
        self.assertEqual(event.timestamp, stamp)

    def test_publickey_ipv6_and_session_process(self):
        line = (
            "2026-02-01T10:00:00Z host sshd-session[27]: Accepted publickey for "
            "alice from 2001:0db8:0:0::1 port 65535 ssh2: ED25519 SHA256:example"
        )
        event = parse_ssh_line(line)
        self.assertEqual(event.source_ip, "2001:db8::1")
        self.assertEqual(event.method, "publickey")
        self.assertTrue(event.success)
        self.assertEqual(event.source_port, 65535)

    def test_failed_publickey(self):
        event = parse_ssh_line(LINE.replace("password", "publickey"))
        self.assertFalse(event.success)
        self.assertEqual(event.method, "publickey")

    def test_invalid_fields(self):
        for field, value in (
            ("192.0.2.15", "999.0.0.1"), ("192.0.2.15", "fe80:::1"),
            ("54321", "0"), ("54321", "65536"), ("2451", "0"),
            ("14:32:10", "25:00:00"), ("Dec  5", "Feb 30"),
            ("Dec  5", "Bad 12"), ("Dec  5 14:32:10", "2025-02-29T12:00:00Z"),
            ("Failed password for", "Accepted password for invalid user"),
        ):
            with self.subTest(field=field, value=value):
                self.assertIsNone(parse_ssh_line(LINE.replace(field, value)))

    def test_unrelated_or_incomplete_lines(self):
        for line in (
            "", LINE.replace("sshd", "sudo"), "prefix " + LINE,
            LINE.split(" port")[0], LINE + " unexpected text",
            "Dec  5 14:32:10 ubuntu sshd[2451]: Invalid user admin from 192.0.2.15 port 54321",
            "Dec  5 14:32:10 ubuntu sshd[2451]: pam_unix(sshd:auth): authentication failure",
        ):
            with self.subTest(line=line):
                self.assertIsNone(parse_ssh_line(line))

    def test_reader_delivers_one_complete_record(self):
        path = Path(self.enterContext(TemporaryDirectory())) / "auth.log"
        path.touch()
        reader = LogReader(path)
        reader.read_new_lines()
        with path.open("a", encoding="utf-8") as stream:
            stream.write("unrelated\n" + LINE[:40])
        self.assertEqual([parse_ssh_line(s) for s in reader.read_new_lines()], [None])
        with path.open("a", encoding="utf-8") as stream:
            stream.write(LINE[40:] + "\n")
        self.assertEqual([parse_ssh_line(s) for s in reader.read_new_lines()], [parse_ssh_line(LINE)])
        self.assertEqual(reader.read_new_lines(), [])
