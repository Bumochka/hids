"""Detect newly observed process names in successive procfs snapshots."""

from collections.abc import Iterable

from hids.config import ProcessesConfig
from hids.events import SecurityEvent, Severity
from hids.native import ProcessStatus


class ProcessDetector:
    """Report each watched (PID, name) once per uninterrupted observation."""

    def __init__(self, config: ProcessesConfig) -> None:
        # Match raw procfs bytes without lossy decoding of unrelated names.
        self._names = {name.encode("utf-8"): name for name in config.watch_names}
        self._previous: set[tuple[int, str]] = set()

    def process(self, snapshot: Iterable[ProcessStatus]) -> list[SecurityEvent]:
        """Consume one complete snapshot, including matches on the first scan."""
        current: set[tuple[int, str]] = set()
        events = []
        for info in snapshot:
            name = self._names.get(info.name)
            if name is None:
                continue
            key = (info.pid, name)
            if key in current:
                continue
            current.add(key)
            if key in self._previous:
                continue
            events.append(SecurityEvent(
                source="processes",
                event_type="watched_process_detected",
                severity=Severity.INFO,
                message="Обнаружен процесс из списка наблюдения",
                details={
                    "name": name,
                    "pid": info.pid,
                    "ppid": info.ppid,
                    "uid": info.uid,
                    "state": info.state.decode("ascii", errors="replace"),
                },
            ))

        # An interrupted scan must not replace the last complete snapshot.
        self._previous = current
        return events
