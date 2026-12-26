"""ctypes bindings for the Linux process information API."""

import ctypes
import os
from functools import cache
from pathlib import Path


class ProcessInfo(ctypes.Structure):
    """Binary layout of HidsProcessInfo from native/hids.h."""

    _fields_ = [
        ("pid", ctypes.c_int32),
        ("ppid", ctypes.c_int32),
        ("uid", ctypes.c_uint32),
    ]


@cache
def _load_library() -> ctypes.CDLL:
    path = Path(__file__).resolve().parents[1] / "build" / "libhids.so"
    lib = ctypes.CDLL(str(path))
    lib.hids_abi_version.argtypes = []
    lib.hids_abi_version.restype = ctypes.c_uint32
    if lib.hids_abi_version() != 1:
        raise RuntimeError("Несовместимая версия ABI libhids.so")
    lib.hids_get_current_process.argtypes = [ctypes.POINTER(ProcessInfo)]
    lib.hids_get_current_process.restype = ctypes.c_int
    return lib


def get_current_process() -> ProcessInfo:
    """Return a fresh Python-owned buffer filled by the native library."""
    info = ProcessInfo()
    status = _load_library().hids_get_current_process(ctypes.byref(info))
    if status != 0:
        raise OSError(status, os.strerror(status))
    return info
