"""Periodic SSH log check for AgentRunner."""

import logging
from collections.abc import Iterator

from hids.config import LogsConfig
from hids.events import SecurityEvent
from hids.logs.detector import SSHFailureDetector
from hids.logs.reader import LogReader
from hids.logs.ssh import parse_ssh_line
from hids.runner import CheckError

logger = logging.getLogger(__name__)


class SSHMonitor:
    """Keep the file cursor and the sliding window across runner cycles."""

    def __init__(self, config: LogsConfig) -> None:
        self.reader = LogReader(config.auth_log)
        self.detector = SSHFailureDetector(config)
        self._started = False

    def check(self) -> Iterator[SecurityEvent]:
        try:
            lines = self.reader.read_new_lines()
        except OSError as exc:
            raise CheckError(f"Не удалось прочитать журнал SSH: {exc}") from exc

        if not self._started:
            self._started = True
            logger.info("Начато наблюдение за журналом SSH: %s", self.reader.path)

        for line in lines:
            event = parse_ssh_line(line)
            if event is None:
                continue
            alert = self.detector.process(event)
            if alert is not None:
                yield alert
