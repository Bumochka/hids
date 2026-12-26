"""Verify the Linux shared library from a real Python process."""

import ctypes
import os
import subprocess
import unittest
from pathlib import Path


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

    def test_abi_version(self):
        self.assertEqual(self.lib.hids_abi_version(), 1)

    def test_calling_process_id(self):
        self.assertEqual(self.lib.hids_getpid(), os.getpid())

    def test_parent_process_id(self):
        self.assertEqual(self.lib.hids_getppid(), os.getppid())

    def test_real_user_id(self):
        self.assertEqual(self.lib.hids_getuid(), os.getuid())
