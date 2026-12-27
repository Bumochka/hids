"""ctypes bindings for Linux processes and TCP/IPv4 sockets."""

import ctypes
import errno
import os
from functools import cache
from pathlib import Path


class NativeLibraryError(RuntimeError):
    """The native library could not be loaded or bound."""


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


class Tcp4Socket(ctypes.Structure):
    """HidsTcp4Socket with ASCII address bytes and host-order numeric ports."""

    _fields_ = [
        ("local_address", ctypes.c_char * 16),
        ("remote_address", ctypes.c_char * 16),
        ("local_port", ctypes.c_uint16),
        ("remote_port", ctypes.c_uint16),
        ("state", ctypes.c_uint8),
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
    lib.hids_list_processes.argtypes = [
        ctypes.POINTER(ctypes.POINTER(ProcessStatus)),
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.hids_list_processes.restype = ctypes.c_int
    lib.hids_free_processes.argtypes = [ctypes.POINTER(ProcessStatus)]
    lib.hids_free_processes.restype = None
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


def list_processes() -> list[ProcessStatus]:
    """Return Python-owned copies of readable Linux process statuses, sorted by PID."""
    try:
        lib = _load_library()
    except (OSError, AttributeError, RuntimeError) as exc:
        raise NativeLibraryError(f"Ошибка libhids.so: {exc}") from exc
    items = ctypes.POINTER(ProcessStatus)()
    count = ctypes.c_size_t()
    try:
        status = lib.hids_list_processes(ctypes.byref(items), ctypes.byref(count))
        if status != 0:
            raise OSError(status, os.strerror(status), "/proc")
        # Indexing alone would leave each object pointing into freed C memory.
        result = [ProcessStatus.from_buffer_copy(items[i]) for i in range(count.value)]
    finally:
        if items:
            lib.hids_free_processes(items)
    result.sort(key=lambda info: info.pid)
    return result


@cache
def _tcp4_scan():
    """Resolve the TCP symbol only when socket monitoring is requested."""
    try:
        scan = _load_library().hids_list_tcp4_sockets
    except (OSError, AttributeError, RuntimeError) as exc:
        raise NativeLibraryError(f"Ошибка libhids.so: {exc}") from exc
    scan.argtypes = [
        ctypes.POINTER(Tcp4Socket),
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    scan.restype = ctypes.c_int
    return scan


def list_tcp4_sockets() -> list[Tcp4Socket]:
    """Read all TCP/IPv4 states in procfs order into a Python-owned buffer."""
    scan = _tcp4_scan()
    capacity = 256
    count = ctypes.c_size_t()
    while True:
        items = (Tcp4Socket * capacity)()
        status = scan(items, capacity, ctypes.byref(count))
        if status == errno.ENOSPC:
            capacity = max(capacity * 2, count.value)
            continue
        if status != 0:
            raise OSError(status, os.strerror(status), "/proc/net/tcp")
        # ctypes views keep their backing array alive after this function returns.
        return items[:count.value]
