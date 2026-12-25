"""Build an in-memory FIM baseline without following symbolic links."""

import os
import stat
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from hids.config import FimConfig
from hids.fim.hashing import sha256_file


@dataclass(frozen=True)
class Baseline:
    hashes: Mapping[Path, str]
    errors: Mapping[Path, str]
    # Subset of errors where the OS confirmed that the path was absent.
    missing: frozenset[Path] = frozenset()


@contextmanager
def _directory(path: Path, *, readable: bool = False) -> Iterator[int]:
    """Open each component separately so O_NOFOLLOW applies to ancestors too."""
    flags = os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", os.O_PATH | flags)
    try:
        for part in path.parts[1:]:
            parent = fd
            fd = os.open(part, os.O_PATH | flags, dir_fd=parent)
            os.close(parent)
        if readable:
            # O_PATH permits relative lookups. Listing needs a readable fd.
            parent = fd
            fd = os.open(".", os.O_RDONLY | flags, dir_fd=parent)
            os.close(parent)
        yield fd
    finally:
        os.close(fd)


def build_baseline(config: FimConfig) -> Baseline:
    """Hash regular files once per absolute path and report incomplete coverage."""
    hashes: dict[Path, str] = {}
    errors: dict[Path, str] = {}
    missing: set[Path] = set()
    roots = set(config.directories)
    pending = list(config.directories)
    visited: set[Path] = set()

    def record_error(path: Path, exc: OSError) -> None:
        errors[path] = str(exc)
        if isinstance(exc, FileNotFoundError):
            missing.add(path)

    def record(path: Path, parent: int, *, explicit: bool) -> None:
        if path in hashes or path in roots:
            return
        try:
            mode = os.stat(path.name or ".", dir_fd=parent, follow_symlinks=False).st_mode
            if stat.S_ISREG(mode):
                if path not in errors:
                    hashes[path] = sha256_file(path.name, dir_fd=parent)
            elif explicit:
                errors[path] = "Ожидался обычный файл"
            elif config.recursive and stat.S_ISDIR(mode):
                pending.append(path)
        except OSError as exc:
            record_error(path, exc)

    for path in config.files:
        try:
            with _directory(path.parent) as parent:
                record(path, parent, explicit=True)
        except OSError as exc:
            record_error(path, exc)

    while pending:
        directory = pending.pop()
        if directory in visited:
            continue
        visited.add(directory)
        try:
            with _directory(directory, readable=True) as fd:
                with os.scandir(fd) as entries:
                    for entry in entries:
                        record(directory / entry.name, fd, explicit=False)
        except OSError as exc:
            record_error(directory, exc)

    return Baseline(MappingProxyType(hashes), MappingProxyType(errors), frozenset(missing))
