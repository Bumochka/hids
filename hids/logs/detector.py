"""Detect bursts of failed SSH authentication attempts in log time."""

from bisect import insort_right
from collections import Counter, deque
from datetime import datetime

from hids.config import LogsConfig
from hids.events import SecurityEvent, Severity
from hids.logs.ssh import SSHAuthEvent, parse_timestamp


class SSHFailureDetector:
    """Keep one sliding window for a single log across successive reads."""

    def __init__(self, config: LogsConfig) -> None:
        self.config = config
        self._failures: deque[tuple[float, str]] = deque()
        self._counts: Counter[str] = Counter()
        self._latest = float("-inf")

    def process(self, event: SSHAuthEvent) -> SecurityEvent | None:
        """Alert only when an IP reaches the threshold in (latest - window, latest]."""
        timestamp = parse_timestamp(event.timestamp, reference=datetime.now()).timestamp()
        self._latest = max(self._latest, timestamp)
        cutoff = self._latest - self.config.window_seconds

        while self._failures and self._failures[0][0] <= cutoff:
            _, expired_ip = self._failures.popleft()
            self._counts[expired_ip] -= 1
            if not self._counts[expired_ip]:
                del self._counts[expired_ip]

        if event.success or timestamp <= cutoff:
            return None

        ip = event.source_ip
        if self._failures and timestamp < self._failures[-1][0]:
            # Late arrivals inside the current window still count.
            insort_right(self._failures, (timestamp, ip), key=lambda item: item[0])
        else:
            self._failures.append((timestamp, ip))
        self._counts[ip] += 1
        if self._counts[ip] != self.config.threshold:
            return None

        return SecurityEvent(
            source="logs",
            event_type="ssh_failed_logins",
            severity=Severity.HIGH,
            message="Достигнут порог неудачных попыток входа по SSH",
            details={
                "source_ip": ip,
                "attempts": self._counts[ip],
                "window_seconds": self.config.window_seconds,
                "username": event.username,
                "log_timestamp": event.timestamp,
            },
        )
