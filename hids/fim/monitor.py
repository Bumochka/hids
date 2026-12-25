"""Adapt FIM snapshots to the agent's periodic check interface."""

import logging
from collections.abc import Iterator
from pathlib import Path

from hids.config import FimConfig
from hids.events import SecurityEvent
from hids.fim.diff import compare_baselines
from hids.fim.scanner import Baseline, build_baseline
from hids.fim.storage import BaselineError, load_baseline, save_baseline
from hids.runner import CheckError

logger = logging.getLogger(__name__)


def _validate_location(config: FimConfig, path: Path) -> None:
    target = path.parent.resolve() / path.name
    if target in config.files or any(target.is_relative_to(d) for d in config.directories):
        raise BaselineError("Храните эталон вне контролируемых файлов и каталогов")


def initialize_baseline(config: FimConfig, path: Path) -> int:
    _validate_location(config, path)
    snapshot = build_baseline(config)
    if snapshot.errors:
        for file, error in snapshot.errors.items():
            logger.error("%s: %s", file, error)
        raise BaselineError("Неполный снимок. Эталон не создан")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    save_baseline(snapshot, path, overwrite=False)
    return len(snapshot.hashes)


class FimMonitor:
    def __init__(self, config: FimConfig, path: Path) -> None:
        _validate_location(config, path)
        self.config = config
        self.baseline: Baseline = load_baseline(path)
        for file in self.baseline.hashes:
            if file in config.files:
                continue
            if not any(
                file.parent == d or (config.recursive and d in file.parents)
                for d in config.directories
            ):
                raise BaselineError(f"Файл эталона вне текущей области FIM: {file}")

    def check(self) -> Iterator[SecurityEvent]:
        current = build_baseline(self.config)
        for path, error in current.errors.items():
            if path in current.missing:
                logger.warning("Отсутствует цель FIM: %s", path)
            else:
                logger.error("%s: %s", path, error)
        yield from compare_baselines(self.baseline, current)
        if current.errors.keys() - current.missing:
            raise CheckError("Сканирование FIM выполнено частично")
