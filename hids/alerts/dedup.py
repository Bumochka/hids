"""Suppress repeated alerts in the sequential agent's delivery path."""

import hashlib
import json
import time
from collections import OrderedDict
from collections.abc import Callable

from hids.config import AlertsConfig
from hids.events import SecurityEvent


_MAX_ENTRIES = 4096


def _fingerprint(event: SecurityEvent) -> bytes:
    record = event.to_dict()
    del record["timestamp"]
    # Sorting also normalizes the order of keys inside details.
    payload = json.dumps(record, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("ascii")).digest()


class AlertDeduplicator:
    """Forward an alert once per fixed interval after successful delivery."""

    def __init__(
        self,
        config: AlertsConfig,
        emit: Callable[[SecurityEvent], None],
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._interval = config.dedup_seconds
        self._emit = emit
        self._clock = clock
        self._sent: OrderedDict[bytes, float] = OrderedDict()

    def emit_if_new(self, event: SecurityEvent) -> bool:
        """Return False for a suppressed repeat. Propagate delivery errors."""
        if self._interval == 0:
            self._emit(event)
            return True

        key = _fingerprint(event)
        now = self._clock()
        # All entries share one interval. Suppressed repeats never move the deadline.
        while self._sent:
            oldest = next(iter(self._sent.values()))
            if now - oldest < self._interval:
                break
            self._sent.popitem(last=False)

        if key in self._sent:
            return False

        self._emit(event)
        self._sent[key] = self._clock()
        if len(self._sent) > _MAX_ENTRIES:
            self._sent.popitem(last=False)
        return True
