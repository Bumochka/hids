"""Detect newly observed TCP/IPv4 listeners outside the allowlist."""

from collections.abc import Iterable

from hids.config import PortsConfig
from hids.events import SecurityEvent, Severity
from hids.ports.listeners import Tcp4Listener


class PortDetector:
    """Report each unexpected binding once per uninterrupted observation."""

    def __init__(self, config: PortsConfig) -> None:
        self._allowed = config.allowed_listeners
        self._previous: frozenset[Tcp4Listener] = frozenset()

    def process(self, listeners: Iterable[Tcp4Listener]) -> list[SecurityEvent]:
        """Consume one complete snapshot, including existing listeners on startup."""
        unexpected = frozenset(listeners) - self._allowed
        events = []
        for listener in sorted(unexpected - self._previous):
            events.append(SecurityEvent(
                source="ports",
                event_type="unexpected_tcp_listener",
                severity=Severity.MEDIUM,
                message="TCP-сокет ожидает подключений на адресе и порту вне списка разрешённых",
                details={
                    "local_address": str(listener.address),
                    "local_port": listener.port,
                },
            ))

        # Commit only a complete snapshot, including a successful empty scan.
        self._previous = unexpected
        return events
