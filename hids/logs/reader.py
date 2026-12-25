"""Incremental, bounded reads from a regular Linux log file."""

import errno
import logging
import os
import stat
from pathlib import Path

logger = logging.getLogger(__name__)
READ_SIZE = 256 * 1024
MAX_LINE_BYTES = 64 * 1024


def _open_log(name: str, flags: int) -> int:
    return os.open(name, flags | os.O_NONBLOCK | os.O_NOFOLLOW)


class LogReader:
    """Follow one file by name. Keep the cursor in memory between polls."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._identity: tuple[int, int] | None = None
        self._offset = 0
        self._pending = b""
        self._skip_line = False

    def read_new_lines(self) -> list[str]:
        """Skip existing history on first open. Propagate file errors to the caller."""
        with open(self.path, "rb", opener=_open_log) as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise OSError(errno.EINVAL, "Ожидался обычный файл журнала", str(self.path))
            identity = (info.st_dev, info.st_ino)
            if self._identity is None:
                # Ignore the rest of a record that started before monitoring.
                if info.st_size:
                    stream.seek(info.st_size - 1)
                    self._skip_line = stream.read(1) != b"\n"
                self._identity = identity
                self._offset = info.st_size
                return []

            reset = identity != self._identity or info.st_size < self._offset
            start = 0 if reset else self._offset
            stream.seek(start)
            data = stream.read(READ_SIZE)

        if reset:
            self._pending = b""
            self._skip_line = False
        self._identity = identity
        self._offset = start + len(data)
        return self._extract_lines(data)

    def _extract_lines(self, data: bytes) -> list[str]:
        if not data:
            return []
        parts = (self._pending + data).split(b"\n")
        self._pending = b""
        lines = []
        for index, part in enumerate(parts):
            complete = index < len(parts) - 1
            if self._skip_line:
                self._skip_line = not complete
            elif len(part) > MAX_LINE_BYTES:
                logger.warning("Пропущена слишком длинная строка в %s", self.path)
                self._skip_line = not complete
            elif complete:
                lines.append(part.removesuffix(b"\r").decode("utf-8", errors="replace"))
            else:
                self._pending = part
        return lines
