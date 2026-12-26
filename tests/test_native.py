"""Verify the Linux shared library from a real Python process."""

import ctypes
import errno
import os
import subprocess
import unittest
from pathlib import Path

from hids.native import ProcessInfo, get_current_process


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
