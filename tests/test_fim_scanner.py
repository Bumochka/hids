import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from hids.config import FimConfig
from hids.fim.hashing import sha256_file
from hids.fim.scanner import build_baseline


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "данные"
        self.folder.mkdir()
        self.file = self.folder / "тест.txt"
        self.file.write_bytes(b"abc")
        self.sub = self.folder / "nested"
        self.sub.mkdir()
        self.hidden = self.sub / ".hidden"
        self.hidden.touch()

    def test_nonrecursive_and_explicit_file(self):
        extra = self.root / "extra"
        extra.touch()
        result = build_baseline(FimConfig(files=(extra,), directories=(self.folder,)))
        self.assertEqual(result.hashes, {p: sha256_file(p) for p in (extra, self.file)})
        self.assertFalse(result.errors)

    def test_recursive_overlap_hashes_each_path_once(self):
        config = FimConfig(files=(self.file,), directories=(self.sub, self.folder), recursive=True)
        with patch("hids.fim.scanner.sha256_file", wraps=sha256_file) as hash_file:
            result = build_baseline(config)
        self.assertEqual(hash_file.call_count, 2)
        self.assertEqual(set(result.hashes), {self.file, self.hidden})
        self.assertFalse(result.errors)

    def test_empty_directory_and_missing_targets(self):
        empty = self.root / "empty"
        empty.mkdir()
        missing = self.root / "missing"
        other = self.root / "other"
        result = build_baseline(FimConfig(files=(missing,), directories=(empty, other)))
        self.assertFalse(result.hashes)
        self.assertEqual(set(result.errors), {missing, other})

    def test_wrong_target_types(self):
        result = build_baseline(FimConfig(files=(self.sub,), directories=(self.file,)))
        self.assertFalse(result.hashes)
        self.assertEqual(set(result.errors), {self.sub, self.file})

    def test_skips_links_loop_and_fifo(self):
        (self.folder / "loop").symlink_to(self.folder)
        (self.folder / "alias").symlink_to(self.file)
        os.mkfifo(self.folder / "pipe")
        result = build_baseline(FimConfig(directories=(self.folder,), recursive=True))
        self.assertEqual(set(result.hashes), {self.file, self.hidden})
        self.assertFalse(result.errors)

    def test_explicit_links_and_linked_ancestors_are_errors(self):
        alias = self.root / "alias"
        alias.symlink_to(self.folder)
        link = self.root / "link"
        link.symlink_to(self.file)
        config = FimConfig(files=(link, alias / self.file.name), directories=(alias,))
        result = build_baseline(config)
        self.assertFalse(result.hashes)
        self.assertEqual(set(result.errors), {link, alias, alias / self.file.name})

    def test_read_error_does_not_discard_other_files(self):
        config = FimConfig(files=(self.file, self.hidden))
        with patch("hids.fim.scanner.sha256_file", side_effect=[PermissionError("denied"), "ok"]):
            result = build_baseline(config)
        self.assertEqual(result.errors, {self.file: "denied"})
        self.assertEqual(result.hashes, {self.hidden: "ok"})

    def test_snapshot_stays_read_only_after_change(self):
        config = FimConfig(files=(self.file,))
        original = build_baseline(config)
        self.file.write_bytes(b"changed")
        self.assertNotEqual(original.hashes, build_baseline(config).hashes)
        with self.assertRaises(TypeError):
            original.hashes[self.file] = "changed"
        with self.assertRaises(TypeError):
            original.errors[self.file] = "changed"
