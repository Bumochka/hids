"""Severity threshold for security alerts."""

from hids.config import AlertsConfig
from hids.events import SecurityEvent, Severity


# StrEnum comparisons are lexical. Severity is declared from lowest to highest.
_RANK = {level: rank for rank, level in enumerate(Severity)}


class SeverityFilter:
    """Accept events at or above the configured minimum severity."""

    def __init__(self, config: AlertsConfig) -> None:
        self._minimum = _RANK[config.min_severity]

    def allows(self, event: SecurityEvent) -> bool:
        return _RANK[event.severity] >= self._minimum
