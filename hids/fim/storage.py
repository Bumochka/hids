"""Versioned JSON storage for complete FIM baselines."""

import json
import os
import re
import stat
from pathlib import Path
from tempfile import NamedTemporaryFile
from types import MappingProxyType

from hids.fim.scanner import Baseline


class BaselineError(ValueError):
    """A snapshot is incomplete or its stored representation is invalid."""


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    # json.load normally keeps only the last occurrence of a repeated key.
    result = {}
    for key, value in pairs:
        if key in result:
            raise BaselineError(f"Повторяющийся ключ JSON: {key!r}")
        result[key] = value
    return result


def _check_entry(path: Path, digest: object) -> None:
    if path.root != "/" or not path.name or ".." in path.parts or "\x00" in str(path):
        raise BaselineError(f"Недопустимый путь файла: {path!r}")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise BaselineError(f"Некорректный SHA-256 для {path!r}")


def save_baseline(baseline: Baseline, path: str | Path, *, overwrite: bool = True) -> None:
    """Atomically publish a baseline in an existing trusted directory."""
    if baseline.errors:
        raise BaselineError("Нельзя сохранить неполный снимок с ошибками сканирования")
    hashes = {}
    for file, digest in baseline.hashes.items():
        if not isinstance(file, Path):
            raise BaselineError("Ключом снимка должен быть Path")
        _check_entry(file, digest)
        hashes[str(file)] = digest

    document = {"version": 1, "algorithm": "sha256", "hashes": hashes}
    path = Path(path)
    temporary = NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, prefix=".fim-", delete=False
    )
    try:
        with temporary as stream:
            json.dump(document, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        if overwrite:
            os.replace(temporary.name, path)
        else:
            # link fails atomically if another writer already published the file.
            os.link(temporary.name, path)
    finally:
        Path(temporary.name).unlink(missing_ok=True)


def _open_baseline(name: str, flags: int) -> int:
    return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)


def load_baseline(path: str | Path) -> Baseline:
    """Read an immutable snapshot. Filesystem failures propagate as OSError."""
    with open(path, encoding="utf-8", opener=_open_baseline) as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise BaselineError(f"Ожидался обычный файл: {path}")
        try:
            data = json.load(stream, object_pairs_hook=_unique_keys)
        except BaselineError:
            raise
        except (ValueError, RecursionError) as exc:
            raise BaselineError(f"Некорректный JSON в {path}: {exc}") from exc

    if not isinstance(data, dict) or set(data) != {"version", "algorithm", "hashes"}:
        raise BaselineError("Неверная структура baseline")
    if type(data["version"]) is not int or data["version"] != 1:
        raise BaselineError("Неподдерживаемая версия baseline")
    if data["algorithm"] != "sha256" or not isinstance(data["hashes"], dict):
        raise BaselineError("Ожидался объект hashes с алгоритмом sha256")

    hashes = {}
    for name, digest in data["hashes"].items():
        file = Path(name)
        if str(file) != name:
            raise BaselineError(f"Ненормализованный путь: {name!r}")
        _check_entry(file, digest)
        hashes[file] = digest
    return Baseline(MappingProxyType(hashes), MappingProxyType({}))
