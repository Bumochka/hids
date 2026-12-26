"""Verify the Linux shared library from a real Python process."""

import ctypes
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class NativeLibraryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Also support running unittest directly from a clean checkout.
        subprocess.run(["make", "native"], cwd=ROOT, check=True, timeout=30)

    def test_abi_version(self):
        library = ctypes.CDLL(str(ROOT / "build" / "libhids.so"))
        library.hids_abi_version.argtypes = []
        library.hids_abi_version.restype = ctypes.c_uint32
        self.assertEqual(library.hids_abi_version(), 1)
