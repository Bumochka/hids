"""Apply the configured policy to the agent's optional alert file."""

from hids.alerts.dedup import AlertDeduplicator
from hids.alerts.filters import SeverityFilter
from hids.alerts.writer import JsonlAlertWriter
from hids.config import AlertsConfig
from hids.events import SecurityEvent


class AlertManager:
    def __init__(self, config: AlertsConfig) -> None:
        self.path = config.file
        self._filter = SeverityFilter(config)
        self._dedup = AlertDeduplicator(config, JsonlAlertWriter(config).write)

    def handle(self, event: SecurityEvent) -> bool:
        """Return True only for a written alert. Propagate file errors to Runner."""
        return self._filter.allows(event) and self._dedup.emit_if_new(event)
