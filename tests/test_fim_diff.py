import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from hids.config import FimConfig
from hids.events import Severity
from hids.fim.diff import compare_baselines
from hids.fim.scanner import Baseline, build_baseline
from hids.fim.storage import BaselineError, load_baseline, save_baseline


class CompareTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "watched"
        self.folder.mkdir()
        self.file = self.folder / "тест.txt"
        self.file.write_bytes(b"abc")
        self.config = FimConfig(directories=(self.folder,), recursive=True)
        self.original = build_baseline(self.config)

    def test_unchanged_content(self):
        self.file.touch()
        self.assertEqual(compare_baselines(self.original, build_baseline(self.config)), [])

    def test_all_changes_against_saved_baseline(self):
        removed = self.folder / "a"
        removed.touch()
        saved = self.root / "baseline.json"
        save_baseline(build_baseline(self.config), saved)
        reference = load_baseline(saved)
        removed.unlink()
        added = self.folder / "b"
        added.touch()
        self.file.write_bytes(b"xyz")
        current = build_baseline(self.config)

        events = compare_baselines(reference, current)
        self.assertEqual([e.event_type for e in events],
                         ["file_deleted", "file_created", "file_modified"])
        self.assertEqual([e.severity for e in events], [Severity.HIGH, Severity.LOW, Severity.HIGH])
        self.assertTrue(all(e.source == "fim" for e in events))
        deleted, created, modified = events
        self.assertEqual(deleted.details, {
            "path": str(removed), "old_sha256": reference.hashes[removed],
        })
        self.assertEqual(created.details, {
            "path": str(added), "new_sha256": current.hashes[added],
        })
        self.assertEqual(modified.details, {
            "path": str(self.file), "old_sha256": reference.hashes[self.file],
            "new_sha256": current.hashes[self.file],
        })
        self.assertEqual(reference, load_baseline(saved))

    def test_explicit_file_missing(self):
        config = FimConfig(files=(self.file,))
        self.file.unlink()
        current = build_baseline(config)
        self.assertIn(self.file, current.missing)
        self.assertIn(self.file, current.errors)
        self.assertEqual(compare_baselines(self.original, current)[0].event_type, "file_deleted")

    def test_missing_directory(self):
        self.file.unlink()
        self.folder.rmdir()
        current = build_baseline(self.config)
        self.assertIn(self.folder, current.missing)
        self.assertEqual(compare_baselines(self.original, current)[0].event_type, "file_deleted")

    def test_unreadable_file_is_not_deleted(self):
        current = Baseline({}, {self.file: "Permission denied"})
        self.assertEqual(compare_baselines(self.original, current), [])

    def test_directory_error_does_not_hide_unrelated_changes(self):
        sibling = self.root / "watched-other" / "test"
        original = Baseline({self.file: "a" * 64, sibling: "b" * 64}, {})
        current = Baseline({}, {self.folder: "Permission denied"})
        events = compare_baselines(original, current)
        self.assertEqual([event.details["path"] for event in events], [str(sibling)])

    def test_incomplete_reference_is_rejected(self):
        with self.assertRaises(BaselineError):
            compare_baselines(Baseline({}, {self.file: "error"}), self.original)

    def test_rename_is_a_deletion_and_creation(self):
        self.file.rename(self.folder / "new")
        events = compare_baselines(self.original, build_baseline(self.config))
        self.assertCountEqual([e.event_type for e in events], ["file_deleted", "file_created"])
