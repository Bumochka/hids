"""Append security events to a private Linux JSON Lines file."""

import errno
import fcntl
import json
import os
import stat
from contextlib import ExitStack
from pathlib import Path

from hids.config import AlertsConfig
from hids.events import SecurityEvent


def _open_parent(path: Path, stack: ExitStack) -> int:
    # O_NOFOLLOW applies only to the last component of each open call.
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open("/", flags)
    stack.callback(os.close, parent)
    for name in path.parent.parts[1:]:
        try:
            child = os.open(name, flags, dir_fd=parent)
        except FileNotFoundError:
            try:
                os.mkdir(name, 0o700, dir_fd=parent)
            except FileExistsError:
                pass  # Another writer created it. Verify it by opening it below.
            child = os.open(name, flags, dir_fd=parent)
        stack.callback(os.close, child)
        parent = child
    return parent


class JsonlAlertWriter:
    """Open and validate the destination on each write, including after rotation."""

    def __init__(self, config: AlertsConfig) -> None:
        self.path = config.file

    def write(self, event: SecurityEvent) -> None:
        text = json.dumps(event.to_dict(), ensure_ascii=False, allow_nan=False)
        data = (text + "\n").encode("utf-8", errors="backslashreplace")
        flags = os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
        with ExitStack() as stack:
            parent = _open_parent(self.path, stack)
            fd = os.open(self.path.name, flags, 0o600, dir_fd=parent)
            stack.callback(os.close, fd)
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(errno.EINVAL, "Ожидался обычный файл алертов", self.path)

            # Keep cooperating writers from interleaving partial writes.
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            info = os.fstat(fd)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
                raise PermissionError(errno.EACCES, "Нужны владелец-агент и права 0600", self.path)
            if info.st_nlink != 1:
                raise OSError(errno.EMLINK, "У журнала должна быть одна ссылка", self.path)
            if info.st_size and os.pread(fd, 1, info.st_size - 1) != b"\n":
                raise OSError(errno.EINVAL, "Последняя строка журнала не завершена", self.path)

            remaining = memoryview(data)
            while remaining:
                written = os.write(fd, remaining)
                if written == 0:
                    raise OSError(errno.EIO, "Не удалось записать алерт", self.path)
                remaining = remaining[written:]
