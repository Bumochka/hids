"""Verify the Linux shared library from a real Python process."""

import ctypes
import errno
import os
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from hids.native import (
    ProcessInfo, ProcessStatus, get_current_process, list_pids, list_processes,
    read_process_status,
)


ROOT = Path(__file__).resolve().parents[1]


class NativeLibraryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Also support running unittest directly from a clean checkout.
        subprocess.run(["make", "native"], cwd=ROOT, check=True, timeout=30)
        cls.lib = ctypes.CDLL(str(ROOT / "build" / "libhids.so"))
        cls.lib.hids_abi_version.argtypes = []
        cls.lib.hids_abi_version.restype = ctypes.c_uint32
        cls.lib.hids_getpid.argtypes = []
        cls.lib.hids_getpid.restype = ctypes.c_int32
        cls.lib.hids_getppid.argtypes = []
        cls.lib.hids_getppid.restype = ctypes.c_int32
        cls.lib.hids_getuid.argtypes = []
        cls.lib.hids_getuid.restype = ctypes.c_uint32
        cls.lib.hids_get_current_process.argtypes = [ctypes.POINTER(ProcessInfo)]
        cls.lib.hids_get_current_process.restype = ctypes.c_int
        cls.lib.hids_read_process_status.argtypes = [
            ctypes.c_int32, ctypes.POINTER(ProcessStatus)
        ]
        cls.lib.hids_read_process_status.restype = ctypes.c_int
        cls.lib.hids_list_pids.argtypes = [
            ctypes.POINTER(ctypes.c_int32), ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)
        ]
        cls.lib.hids_list_pids.restype = ctypes.c_int
        cls.lib.hids_list_processes.argtypes = [
            ctypes.POINTER(ctypes.POINTER(ProcessStatus)), ctypes.POINTER(ctypes.c_size_t)
        ]
        cls.lib.hids_list_processes.restype = ctypes.c_int
        cls.lib.hids_free_processes.argtypes = [ctypes.POINTER(ProcessStatus)]
        cls.lib.hids_free_processes.restype = None

    def test_process_array_growth(self):
        # Force at least one growth even in a minimal PID namespace.
        children = []
        try:
            for _ in range(8):
                children.append(subprocess.Popen(["sleep", "30"]))
            processes = list_processes()
            pids = [info.pid for info in processes]
            self.assertEqual(pids, sorted(pids))
            by_pid = {info.pid: info for info in processes}
            self.assertEqual(by_pid[os.getpid()].uid, os.getuid())
            for child in children:
                self.assertEqual(by_pid[child.pid].ppid, os.getpid())
        finally:
            for child in children:
                child.terminate()
                child.wait()

    def test_process_array_null_arguments(self):
        items = ctypes.POINTER(ProcessStatus)()
        count = ctypes.c_size_t()
        scan = self.lib.hids_list_processes
        self.assertEqual(scan(None, ctypes.byref(count)), errno.EINVAL)
        self.assertEqual(scan(ctypes.byref(items), None), errno.EINVAL)
        self.assertIsNone(self.lib.hids_free_processes(None))

    @patch("hids.native._load_library")
    def test_process_array_copies_before_free(self, load):
        source = (ProcessStatus * 2)(ProcessStatus(pid=42, name=b"first"), ProcessStatus(pid=7))

        def scan(out, count):
            ctypes.cast(out, ctypes.POINTER(ctypes.POINTER(ProcessStatus)))[0] = source
            ctypes.cast(count, ctypes.POINTER(ctypes.c_size_t))[0] = len(source)
            return 0

        def release(items):
            self.assertEqual(ctypes.addressof(items.contents), ctypes.addressof(source))
            ctypes.memset(source, 0, ctypes.sizeof(source))

        lib = load.return_value
        lib.hids_list_processes.side_effect = scan
        lib.hids_free_processes.side_effect = release
        result = list_processes()
        lib.hids_free_processes.assert_called_once()
        self.assertEqual([item.pid for item in result], [7, 42])
        self.assertEqual(result[1].name, b"first")

    def test_process_array_released_on_copy_failure(self):
        with patch("hids.native._load_library", return_value=self.lib), patch.object(
            self.lib, "hids_free_processes", wraps=self.lib.hids_free_processes
        ) as release, patch.object(ProcessStatus, "from_buffer_copy", side_effect=MemoryError):
            with self.assertRaises(MemoryError):
                list_processes()
            release.assert_called_once()

    @patch("hids.native._load_library")
    def test_process_array_empty(self, load):
        load.return_value.hids_list_processes.return_value = 0
        self.assertEqual(list_processes(), [])
        load.return_value.hids_free_processes.assert_not_called()

    @patch("hids.native._load_library")
    def test_process_array_allocation_error(self, load):
        load.return_value.hids_list_processes.return_value = errno.ENOMEM
        with self.assertRaises(OSError) as exc:
            list_processes()
        self.assertEqual(exc.exception.errno, errno.ENOMEM)
        load.return_value.hids_free_processes.assert_not_called()

    def test_list_visible_pids(self):
        pids = list_pids()
        self.assertIn(os.getpid(), pids)
        self.assertEqual(pids, sorted(set(pids)))
        self.assertTrue(all(pid > 0 for pid in pids))

    def test_short_pid_buffer_preserves_guard(self):
        count = ctypes.c_size_t()
        buffer = (ctypes.c_int32 * 2)(0, -1)
        with subprocess.Popen(["sleep", "30"]) as child:
            try:
                self.assertIn(child.pid, list_pids())
                status = self.lib.hids_list_pids(buffer, 1, ctypes.byref(count))
                self.assertEqual(status, errno.ENOSPC)
                self.assertGreaterEqual(count.value, 2)
                self.assertGreater(buffer[0], 0)
                self.assertEqual(buffer[1], -1)
            finally:
                child.terminate()

    def test_pid_count_and_invalid_pointers(self):
        count = ctypes.c_size_t()
        scan = self.lib.hids_list_pids
        self.assertEqual(scan(None, 0, ctypes.byref(count)), errno.ENOSPC)
        self.assertGreater(count.value, 0)
        self.assertEqual(scan(None, 1, ctypes.byref(count)), errno.EINVAL)
        self.assertEqual(scan(None, 0, None), errno.EINVAL)

    @patch("hids.native._load_library")
    def test_pid_list_retries_after_growth(self, load):
        capacities = []

        def scan(buffer, capacity, count):
            capacities.append(capacity)
            output = ctypes.cast(count, ctypes.POINTER(ctypes.c_size_t))
            if len(capacities) == 1:
                output[0] = capacity + 1
                return errno.ENOSPC
            buffer[0], buffer[1] = 42, 1
            output[0] = 2
            return 0

        load.return_value.hids_list_pids.side_effect = scan
        self.assertEqual(list_pids(), [1, 42])
        self.assertGreater(capacities[1], capacities[0])

    @patch("hids.native._load_library")
    def test_pid_list_propagates_errors(self, load):
        load.return_value.hids_list_pids.return_value = errno.EACCES
        with self.assertRaises(PermissionError):
            list_pids()

    def test_abi_version(self):
        self.assertEqual(self.lib.hids_abi_version(), 1)

    def test_calling_process_id(self):
        self.assertEqual(self.lib.hids_getpid(), os.getpid())

    def test_parent_process_id(self):
        self.assertEqual(self.lib.hids_getppid(), os.getppid())

    def test_real_user_id(self):
        self.assertEqual(self.lib.hids_getuid(), os.getuid())

    def test_process_layout(self):
        self.assertEqual(ctypes.sizeof(ProcessInfo), 12)
        self.assertEqual(ctypes.alignment(ProcessInfo), 4)
        self.assertEqual(ProcessInfo.pid.offset, 0)
        self.assertEqual(ProcessInfo.ppid.offset, 4)
        self.assertEqual(ProcessInfo.uid.offset, 8)

    def test_current_process(self):
        info = get_current_process()
        self.assertEqual(info.pid, os.getpid())
        self.assertEqual(info.ppid, os.getppid())
        self.assertEqual(info.uid, os.getuid())

    def test_null_output_returns_error(self):
        self.assertEqual(self.lib.hids_get_current_process(None), errno.EINVAL)

    def test_calls_have_independent_buffers(self):
        first = get_current_process()
        second = get_current_process()
        self.assertNotEqual(ctypes.addressof(first), ctypes.addressof(second))
        first.pid = -1
        self.assertEqual(second.pid, os.getpid())

    def test_status_layout(self):
        self.assertEqual(ctypes.sizeof(ProcessStatus), 80)
        self.assertEqual(ctypes.alignment(ProcessStatus), 4)
        self.assertEqual(ProcessStatus.name.offset, 12)
        self.assertEqual(ProcessStatus.state.offset, 76)

    def test_self_status(self):
        info = read_process_status(os.getpid())
        self.assertEqual((info.pid, info.ppid, info.uid),
                         (os.getpid(), os.getppid(), os.getuid()))
        self.assertEqual(info.name, Path("/proc/self/comm").read_bytes().removesuffix(b"\n"))
        self.assertEqual(info.state, b"R")

    def test_child_name_with_spaces_and_colon(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        command = root / "test: sleeper"
        command.symlink_to("/bin/sleep")
        with subprocess.Popen([command, "30"]) as child:
            try:
                info = read_process_status(child.pid)
                self.assertEqual(info.pid, child.pid)
                self.assertEqual(info.ppid, os.getpid())
                self.assertEqual(info.name, b"test: sleeper")
            finally:
                child.terminate()

    def test_invalid_python_pid(self):
        for pid in (0, -1, True, 1.5, "1", 2**32 + os.getpid()):
            with self.subTest(pid=pid), self.assertRaises(ValueError):
                read_process_status(pid)

    def test_invalid_c_arguments(self):
        read = self.lib.hids_read_process_status
        self.assertEqual(read(os.getpid(), None), errno.EINVAL)
        info = ProcessStatus()
        for pid in (-1, 0):
            self.assertEqual(read(pid, ctypes.byref(info)), errno.EINVAL)

    def test_absent_pid_preserves_output(self):
        pid = 2**31 - 1
        info = ProcessStatus(pid=42, name=b"unchanged")
        before = bytes(info)
        status = self.lib.hids_read_process_status(pid, ctypes.byref(info))
        self.assertEqual(status, errno.ENOENT)
        self.assertEqual(bytes(info), before)
        with self.assertRaises(FileNotFoundError):
            read_process_status(pid)
