import errno
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from hids.logs.reader import MAX_LINE_BYTES, READ_SIZE, LogReader


class LogReaderTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.path = root / "журнал.log"
        self.path.touch()
        self.reader = LogReader(self.path)

    def append(self, data: bytes):
        with self.path.open("ab") as stream:
            stream.write(data)

    def test_skip_history_and_return_new_lines_once(self):
        self.append(b"old\n")
        self.assertEqual(self.reader.read_new_lines(), [])
        self.append(b"one\ntwo\r\n\n")
        self.assertEqual(self.reader.read_new_lines(), ["one", "two", ""])
        self.assertEqual(self.reader.read_new_lines(), [])

    def test_skip_partial_history(self):
        self.append(b"old")
        self.reader.read_new_lines()
        self.append(b" tail")
        self.assertEqual(self.reader.read_new_lines(), [])
        self.append(b"\nnew\n")
        self.assertEqual(self.reader.read_new_lines(), ["new"])

    def test_split_utf8_character_and_incomplete_line(self):
        self.reader.read_new_lines()
        data = "вход".encode()
        self.append(data[:1])
        self.assertEqual(self.reader.read_new_lines(), [])
        self.append(data[1:])
        self.assertEqual(self.reader.read_new_lines(), [])
        self.append(b"\n")
        self.assertEqual(self.reader.read_new_lines(), ["вход"])

    def test_invalid_utf8(self):
        self.reader.read_new_lines()
        self.append(b"x\xff\nnext\n")
        self.assertEqual(self.reader.read_new_lines(), ["x\ufffd", "next"])

    def test_replacement_does_not_join_fragments(self):
        self.reader.read_new_lines()
        self.append(b"partial")
        self.reader.read_new_lines()
        self.path.rename(self.path.with_suffix(".old"))
        self.append(b"replacement\n")
        self.assertEqual(self.reader.read_new_lines(), ["replacement"])

    def test_truncation_resets_cursor(self):
        self.append(b"history\n")
        self.reader.read_new_lines()
        self.path.write_bytes(b"new\n")
        self.assertEqual(self.reader.read_new_lines(), ["new"])

    def test_missing_file_does_not_reset_cursor(self):
        self.reader.read_new_lines()
        self.append(b"one\n")
        old = self.path.rename(self.path.with_suffix(".old"))
        with self.assertRaises(FileNotFoundError):
            self.reader.read_new_lines()
        old.rename(self.path)
        self.assertEqual(self.reader.read_new_lines(), ["one"])

    def test_read_budget_and_line_boundary(self):
        self.reader.read_new_lines()
        record = b"a" * (MAX_LINE_BYTES - 1) + b"\n"
        self.append(record * (READ_SIZE // len(record)) + b"next\n")
        self.assertEqual(len(self.reader.read_new_lines()), READ_SIZE // len(record))
        self.assertEqual(self.reader.read_new_lines(), ["next"])

    def test_oversized_record_is_skipped_until_newline(self):
        self.reader.read_new_lines()
        self.append(b"x" * READ_SIZE + b"tail\nvalid\n")
        with self.assertLogs("hids.logs.reader", level="WARNING"):
            self.assertEqual(self.reader.read_new_lines(), [])
        self.assertEqual(self.reader.read_new_lines(), ["valid"])

    def test_reject_fifo_and_final_symlink(self):
        fifo = self.path.with_name("pipe")
        os.mkfifo(fifo)
        with self.assertRaises(OSError) as error:
            LogReader(fifo).read_new_lines()
        self.assertEqual(error.exception.errno, errno.EINVAL)
        link = self.path.with_name("link")
        link.symlink_to(self.path)
        with self.assertRaises(OSError) as error:
            LogReader(link).read_new_lines()
        self.assertEqual(error.exception.errno, errno.ELOOP)
