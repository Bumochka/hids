import errno
import hashlib
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from hids.fim.hashing import CHUNK_SIZE, sha256_file


class FileHashTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.path = Path(directory) / "данные.bin"

    def test_empty_file(self):
        self.path.touch()
        self.assertEqual(
            sha256_file(self.path),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )

    def test_known_digest_without_trailing_newline(self):
        self.path.write_bytes(b"abc")
        self.assertEqual(
            sha256_file(str(self.path)),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )

    def test_binary_data_at_chunk_boundaries(self):
        data = bytes(range(256)) * (2 * CHUNK_SIZE // 256 + 1)
        for size in (CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, 2 * CHUNK_SIZE + 3):
            with self.subTest(size=size):
                self.path.write_bytes(data[:size])
                self.assertEqual(sha256_file(self.path), hashlib.sha256(data[:size]).hexdigest())

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            sha256_file(self.path)

    def test_directory(self):
        with self.assertRaises(IsADirectoryError):
            sha256_file(self.path.parent)

    def test_final_symlink_is_not_followed(self):
        target = self.path.with_suffix(".txt")
        target.write_bytes(b"abc")
        self.path.symlink_to(target)
        with self.assertRaises(OSError) as error:
            sha256_file(self.path)
        self.assertEqual(error.exception.errno, errno.ELOOP)

    def test_fifo_is_rejected(self):
        os.mkfifo(self.path)
        with self.assertRaises(OSError) as error:
            sha256_file(self.path)
        self.assertEqual(error.exception.errno, errno.EINVAL)
