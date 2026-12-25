"""Streaming SHA-256 for regular files on Linux."""

import errno
import hashlib
import os
import stat
from pathlib import Path

CHUNK_SIZE = 64 * 1024


def sha256_file(path: str | Path, *, dir_fd: int | None = None) -> str:
    """Return a lowercase hex digest. Propagate filesystem errors as OSError."""
    def _open_file(name: str, flags: int) -> int:
        # Avoid waiting for a FIFO writer before inspecting the descriptor.
        return os.open(name, flags | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=dir_fd)

    digest = hashlib.sha256()
    with open(path, "rb", opener=_open_file) as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError(errno.EINVAL, "Ожидался обычный файл", os.fspath(path))
        while chunk := stream.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()
