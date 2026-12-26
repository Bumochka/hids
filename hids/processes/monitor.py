"""Periodic Linux process check for AgentRunner."""

from collections.abc import Iterator

from hids.config import ProcessesConfig
from hids.events import SecurityEvent
from hids.native import NativeLibraryError, list_processes
from hids.processes.detector import ProcessDetector
from hids.runner import CheckError


class ProcessMonitor:
    def __init__(self, config: ProcessesConfig) -> None:
        self.detector = ProcessDetector(config)

    def check(self) -> Iterator[SecurityEvent]:
        try:
            snapshot = list_processes()
        except NativeLibraryError as exc:
            raise CheckError(
                f"{exc}. Выполните make native и перезапустите агент"
            ) from exc
        except OSError as exc:
            raise CheckError(f"Не удалось получить снимок процессов: {exc}") from exc
        yield from self.detector.process(snapshot)
