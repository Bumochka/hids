import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from hids.config import FimConfig
from hids.fim.scanner import Baseline, build_baseline
from hids.fim.storage import BaselineError, load_baseline, save_baseline


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.path = self.root / "baseline.json"
        self.file = self.root / "мой файл.txt"
        self.file.write_bytes(b"abc")
        self.snapshot = build_baseline(FimConfig(files=(self.file,)))

    def test_round_trip_without_access_to_original(self):
        save_baseline(self.snapshot, self.path)
        self.file.unlink()
        loaded = load_baseline(str(self.path))
        self.assertEqual(loaded, self.snapshot)
        self.assertEqual(self.path.stat().st_mode & 0o077, 0)
        with self.assertRaises(TypeError):
            loaded.hashes[self.file] = "changed"
        with self.assertRaises(TypeError):
            loaded.errors[self.file] = "changed"

    def test_complete_empty_snapshot_can_be_replaced(self):
        empty = Baseline({}, {})
        save_baseline(empty, self.path)
        self.assertEqual(load_baseline(self.path), empty)
        save_baseline(self.snapshot, self.path)
        self.assertEqual(load_baseline(self.path), self.snapshot)

    def test_invalid_snapshot_preserves_previous_file(self):
        save_baseline(self.snapshot, self.path)
        for invalid in (
            Baseline(self.snapshot.hashes, {self.root: "denied"}),
            Baseline({self.file: "invalid"}, {}),
            Baseline({Path("relative"): "a" * 64}, {}),
        ):
            with self.subTest(snapshot=invalid):
                with self.assertRaises(BaselineError):
                    save_baseline(invalid, self.path)
                self.assertEqual(load_baseline(self.path), self.snapshot)

    def test_failed_write_or_replace_cleans_up(self):
        save_baseline(self.snapshot, self.path)
        for operation in ("fsync", "replace"):
            with self.subTest(operation=operation):
                with patch(f"hids.fim.storage.os.{operation}", side_effect=OSError("failure")):
                    with self.assertRaises(OSError):
                        save_baseline(Baseline({}, {}), self.path)
                self.assertEqual(load_baseline(self.path), self.snapshot)
                self.assertEqual(set(self.root.iterdir()), {self.file, self.path})

    def test_missing_file_is_not_an_empty_baseline(self):
        with self.assertRaises(FileNotFoundError):
            load_baseline(self.path)

    def test_invalid_json_and_duplicate_keys(self):
        for content in (
            b'{"version":', b'\xff',
            b'{"version":1,"version":1,"algorithm":"sha256","hashes":{}}',
        ):
            with self.subTest(content=content):
                self.path.write_bytes(content)
                with self.assertRaises(BaselineError):
                    load_baseline(self.path)

    def test_invalid_schema_or_entries(self):
        header = {"version": 1, "algorithm": "sha256", "hashes": {}}
        for changes in (
            {"version": 2}, {"version": True}, {"algorithm": "other"},
            {"unknown": 1}, {"hashes": []}, {"hashes": {"/file": 1}},
            {"hashes": {"/file": "z" * 64}}, {"hashes": {"/file": "a" * 63}},
            {"hashes": {"relative": "a" * 64}}, {"hashes": {"/a/../b": "a" * 64}},
            {"hashes": {"/a/./b": "a" * 64}},
        ):
            with self.subTest(changes=changes):
                self.path.write_text(json.dumps(header | changes), encoding="utf-8")
                with self.assertRaises(BaselineError):
                    load_baseline(self.path)

    def test_rejects_symlink_and_fifo(self):
        self.path.symlink_to(self.file)
        with self.assertRaises(OSError):
            load_baseline(self.path)
        self.path.unlink()
        os.mkfifo(self.path)
        with self.assertRaises(BaselineError):
            load_baseline(self.path)
