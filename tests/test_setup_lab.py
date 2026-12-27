import io
import stat
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from ipaddress import IPv4Address
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from hids.config import load_config, validate_config
from hids.events import Severity
from hids.fim.monitor import FimMonitor
from hids.fim.storage import BaselineError, load_baseline
from hids.native import NativeLibraryError, Tcp4Socket, list_tcp4_sockets
from hids.ports.listeners import Tcp4Listener
from scripts.setup_lab import create_lab, main


class LabTests(unittest.TestCase):
    def setUp(self):
        self.parent = Path(self.enterContext(TemporaryDirectory())) / 'стенд "WSL"'
        self.parent.mkdir()
        self.scan = self.enterContext(patch("scripts.setup_lab.list_tcp4_sockets", return_value=[]))

    def test_private_lab_with_clean_baseline(self):
        root = create_lab(self.parent)
        config = validate_config(load_config(root / "hids.toml"))
        self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
        self.assertEqual(config.fim.directories, (root / "watched",))
        baseline = root / "baseline.json"
        self.assertEqual(set(load_baseline(baseline).hashes), {
            root / "watched/settings.conf", root / "watched/users.txt",
        })
        self.assertEqual(list(FimMonitor(config.fim, baseline).check()), [])
        self.assertEqual(config.logs.auth_log, root / "auth.log")
        self.assertEqual(config.logs.auth_log.read_bytes(), b"")
        self.assertEqual(config.alerts.file, root / "alerts.jsonl")
        self.assertEqual(config.alerts.min_severity, Severity.INFO)
        self.assertFalse(config.alerts.file.exists())
        self.assertEqual(config.processes.watch_names, (root.name,))
        self.assertLessEqual(len(root.name.encode()), 15)
        self.assertEqual(config.ports.allowed_listeners, frozenset())

    def test_allowlist_only_contains_existing_listeners(self):
        self.scan.return_value = [
            Tcp4Socket(local_address=b"127.0.0.1", local_port=8080, state=10),
            Tcp4Socket(local_address=b"127.0.0.1", local_port=9090, state=1),
        ]
        root = create_lab(self.parent)
        config = validate_config(load_config(root / "hids.toml"))
        self.assertEqual(config.ports.allowed_listeners,
                         {Tcp4Listener(IPv4Address("127.0.0.1"), 8080)})

    def test_repeated_setup_preserves_previous_lab(self):
        first = create_lab(self.parent)
        saved = (first / "baseline.json").read_bytes()
        (first / "auth.log").write_bytes(b"existing")
        second = create_lab(self.parent)
        self.assertNotEqual(first, second)
        self.assertEqual((first / "baseline.json").read_bytes(), saved)
        self.assertEqual((first / "auth.log").read_bytes(), b"existing")
        self.assertEqual((second / "auth.log").read_bytes(), b"")

    def test_failure_removes_only_incomplete_lab(self):
        first = create_lab(self.parent)
        with patch("scripts.setup_lab.initialize_baseline", side_effect=BaselineError("failed")):
            with self.assertRaises(BaselineError):
                create_lab(self.parent)
        self.assertEqual(list(self.parent.iterdir()), [first])

    @patch.object(sys, "argv", ["setup_lab"])
    def test_missing_library_reports_error_on_stderr(self):
        self.scan.side_effect = NativeLibraryError("libhids.so")
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("make native", err.getvalue())

    def test_generated_lab_runs_with_agent(self):
        project = Path(__file__).resolve().parents[1]
        subprocess.run(["make", "native"], cwd=project, check=True, timeout=30)
        self.scan.side_effect = list_tcp4_sockets
        root = create_lab(self.parent)
        result = subprocess.run(
            [sys.executable, "-B", "-m", "hids", "--config", root / "hids.toml",
             "--baseline", root / "baseline.json", "--once"],
            cwd=project, text=True, capture_output=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
