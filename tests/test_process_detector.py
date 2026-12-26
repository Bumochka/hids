import json
import unittest

from hids.config import ProcessesConfig
from hids.events import Severity
from hids.native import ProcessStatus
from hids.processes.detector import ProcessDetector


class ProcessDetectorTests(unittest.TestCase):
    def setUp(self):
        self.detector = ProcessDetector(ProcessesConfig(("sleep", "тест: агент")))
        self.proc = ProcessStatus(pid=42, ppid=12, uid=1000, name=b"sleep", state=b"S")

    def test_first_snapshot_event(self):
        event, = self.detector.process([self.proc])
        self.assertEqual(event.source, "processes")
        self.assertEqual(event.event_type, "watched_process_detected")
        self.assertEqual(event.severity, Severity.INFO)
        self.proc.pid = 99
        self.assertEqual(json.loads(json.dumps(event.to_dict()))["details"], {
            "pid": 42, "ppid": 12, "uid": 1000, "name": "sleep", "state": "S",
        })

    def test_exact_matching_only(self):
        names = [b"Sleep", b"sleeper", b"sleep ", b"\xffsleep", b"bash"]
        snapshot = [ProcessStatus(pid=i, name=name) for i, name in enumerate(names, 1)]
        self.assertEqual(self.detector.process(snapshot), [])

    def test_no_duplicates_within_or_between_snapshots(self):
        self.assertEqual(len(self.detector.process([self.proc, self.proc])), 1)
        self.proc.state = b"R"
        self.proc.ppid = 1
        self.assertEqual(self.detector.process([self.proc]), [])
        self.assertEqual(self.detector.process([self.proc]), [])

    def test_same_name_new_pid(self):
        self.detector.process([self.proc])
        other = ProcessStatus(pid=43, name=b"sleep", state=b"S")
        event, = self.detector.process([self.proc, other])
        self.assertEqual(event.details["pid"], 43)

    def test_same_pid_new_watched_name(self):
        self.detector.process([self.proc])
        self.proc.name = "тест: агент".encode()
        event, = self.detector.process([self.proc])
        self.assertEqual(event.details["name"], "тест: агент")

    def test_absence_allows_rediscovery(self):
        self.detector.process([self.proc])
        self.assertEqual(self.detector.process([]), [])
        self.assertEqual(len(self.detector.process([self.proc])), 1)

    def test_failed_iteration_preserves_previous_snapshot(self):
        self.detector.process([self.proc])
        other = ProcessStatus(pid=43, name=b"sleep", state=b"S")

        def interrupted():
            yield other
            raise OSError("scan interrupted")

        with self.assertRaises(OSError):
            self.detector.process(interrupted())
        event, = self.detector.process([self.proc, other])
        self.assertEqual(event.details["pid"], 43)
