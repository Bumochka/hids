"""Sequential execution of HIDS checks."""

import logging
from collections.abc import Callable, Iterable, Mapping
from threading import Event

from hids.config import AgentConfig
from hids.events import SecurityEvent

logger = logging.getLogger(__name__)
Check = Callable[[], Iterable[SecurityEvent]]


class AgentRunner:
    def __init__(
        self,
        config: AgentConfig,
        checks: Mapping[str, Check],
        on_event: Callable[[SecurityEvent], None],
    ) -> None:
        self.config = config
        self.checks = dict(checks)
        self.on_event = on_event
        self._stop = Event()

    def stop(self) -> None:
        """Request shutdown and wake the runner if it is waiting."""
        self._stop.set()

    def run_once(self) -> bool:
        """Run one pass. Return False if any check failed."""
        success = True
        logger.debug("Начало цикла проверок")
        for name, check in self.checks.items():
            try:
                events = iter(check())
            except Exception:
                logger.exception("Ошибка проверки %s", name)
                success = False
                continue
            while True:
                try:
                    event = next(events)
                except StopIteration:
                    break
                except Exception:
                    logger.exception("Ошибка проверки %s", name)
                    success = False
                    break
                self.on_event(event)
        logger.debug("Конец цикла проверок")
        return success

    def run(self) -> None:
        """Wait between completed passes, including after failed checks."""
        while not self._stop.is_set():
            self.run_once()
            if self._stop.wait(self.config.interval_seconds):
                break
