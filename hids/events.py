"""Shared security events emitted by HIDS detectors."""

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from types import MappingProxyType


class Severity(StrEnum):
    """Declared in increasing order of severity for alert filtering."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True, kw_only=True)
class SecurityEvent:
    """Snapshot of a detection, timestamped when the event is created."""

    source: str
    event_type: str
    severity: Severity
    message: str
    details: Mapping[str, str | int | bool] = field(default_factory=dict, hash=False)
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC), init=False)

    def __post_init__(self) -> None:
        for name in ("source", "event_type", "message"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} должен быть непустой строкой")
        if not isinstance(self.severity, Severity):
            raise TypeError("severity должен быть экземпляром Severity")
        if not isinstance(self.details, Mapping):
            raise TypeError("details должен быть словарём или другим отображением")

        # A frozen dataclass alone does not protect a caller-owned dictionary.
        snapshot = dict(self.details)
        for key, value in snapshot.items():
            if not isinstance(key, str) or not key.strip():
                raise ValueError("Ключ details должен быть непустой строкой")
            if type(value) not in (str, int, bool):
                raise TypeError(f"details[{key!r}] допускает только str, int или bool")
        object.__setattr__(self, "details", MappingProxyType(snapshot))

    def to_json_line(self) -> bytes:
        """Encode a single UTF-8 record for stdout and the alert journal."""
        text = json.dumps(self.to_dict(), ensure_ascii=False, allow_nan=False)
        # Escape surrogateescape code points from Linux paths as JSON \uXXXX.
        return (text + "\n").encode("utf-8", errors="backslashreplace")

    def to_dict(self) -> dict[str, object]:
        """Return a detached, JSON-compatible representation."""
        return {
            "timestamp": self.timestamp.isoformat().replace("+00:00", "Z"),
            "source": self.source,
            "event_type": self.event_type,
            "severity": self.severity.value,
            "message": self.message,
            "details": dict(self.details),
        }
