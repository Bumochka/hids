"""ctypes bindings for the Linux process information API."""

import ctypes
import errno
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


class ProcessStatus(ctypes.Structure):
    """Fields read from Linux procfs. Name and state are raw bytes."""

    _fields_ = [
        ("pid", ctypes.c_int32),
        ("ppid", ctypes.c_int32),
        ("uid", ctypes.c_uint32),
        ("name", ctypes.c_char * 64),
        ("state", ctypes.c_char),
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
    lib.hids_read_process_status.argtypes = [ctypes.c_int32, ctypes.POINTER(ProcessStatus)]
    lib.hids_read_process_status.restype = ctypes.c_int
    lib.hids_list_pids.argtypes = [
        ctypes.POINTER(ctypes.c_int32),
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.hids_list_pids.restype = ctypes.c_int
    return lib


def get_current_process() -> ProcessInfo:
    """Return a fresh Python-owned buffer filled by the native library."""
    info = ProcessInfo()
    status = _load_library().hids_get_current_process(ctypes.byref(info))
    if status != 0:
        raise OSError(status, os.strerror(status))
    return info


def read_process_status(pid: int) -> ProcessStatus:
    """Read one PID. Reject values that ctypes would silently truncate."""
    if type(pid) is not int or not 1 <= pid <= 2**31 - 1:
        raise ValueError("PID должен быть положительным целым числом в диапазоне int32_t")
    info = ProcessStatus()
    status = _load_library().hids_read_process_status(pid, ctypes.byref(info))
    if status != 0:
        raise OSError(status, os.strerror(status), f"/proc/{pid}/status")
    return info


def list_pids() -> list[int]:
    """Return sorted process IDs visible in the current Linux /proc mount."""
    lib = _load_library()
    capacity = 256
    count = ctypes.c_size_t()
    while True:
        buffer = (ctypes.c_int32 * capacity)()
        status = lib.hids_list_pids(buffer, capacity, ctypes.byref(count))
        if status == errno.ENOSPC:
            # Leave room for processes created between directory scans.
            capacity = max(capacity * 2, count.value)
            continue
        if status != 0:
            raise OSError(status, os.strerror(status), "/proc")
        return sorted(buffer[:count.value])
