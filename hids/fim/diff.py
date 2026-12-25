"""Compare two FIM snapshots covering the same monitored paths."""

from hids.events import SecurityEvent, Severity
from hids.fim.scanner import Baseline
from hids.fim.storage import BaselineError


def compare_baselines(baseline: Baseline, current: Baseline) -> list[SecurityEvent]:
    """Report changes in path order without reading files or updating the reference."""
    if baseline.errors:
        raise BaselineError("Нельзя сравнивать с неполным эталонным снимком")

    blocked = current.errors.keys() - current.missing
    events = []
    for path in sorted(baseline.hashes.keys() | current.hashes.keys()):
        old = baseline.hashes.get(path)
        new = current.hashes.get(path)
        if old == new:
            continue

        details = {"path": str(path)}
        if old is not None:
            details["old_sha256"] = old
        if new is not None:
            details["new_sha256"] = new

        if old is None:
            event_type = "file_created"
            severity = Severity.LOW
            message = "Обнаружен новый файл"
        elif new is None:
            # A failed directory listing hides the entire subtree.
            if path in blocked or any(parent in blocked for parent in path.parents):
                continue
            event_type = "file_deleted"
            severity = Severity.HIGH
            message = "Файл удалён"
        else:
            event_type = "file_modified"
            severity = Severity.HIGH
            message = "Изменилось содержимое файла"

        events.append(SecurityEvent(
            source="fim",
            event_type=event_type,
            severity=severity,
            message=message,
            details=details,
        ))
    return events
