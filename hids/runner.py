"""Sequential execution of HIDS checks."""

import logging
import time
from collections.abc import Callable, Iterable, Mapping

from hids.alerts.manager import AlertManager
from hids.config import AgentConfig
from hids.events import SecurityEvent

logger = logging.getLogger(__name__)
Check = Callable[[], Iterable[SecurityEvent]]


class CheckError(Exception):
    """Expected detector failure, possibly after delivering partial results."""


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
        self._alerts = AlertManager(config.alerts) if config.alerts is not None else None
        self._stopping = False

    def stop(self) -> None:
        """Request shutdown without acquiring a lock in a signal handler."""
        self._stopping = True

    def run_once(self) -> bool:
        """Run one pass. Return False on a failed check or alert write."""
        success = True
        logger.debug("Начало цикла проверок")
        for name, check in self.checks.items():
            if self._stopping:
                break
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
                except CheckError as exc:
                    logger.error("Ошибка проверки %s: %s", name, exc)
                    success = False
                    break
                except Exception:
                    logger.exception("Ошибка проверки %s", name)
                    success = False
                    break
                self.on_event(event)
                if self._alerts is not None:
                    try:
                        self._alerts.handle(event)
                    except OSError as exc:
                        logger.error("Ошибка записи алерта %s в %s: %s",
                                     event.event_type, self._alerts.path, exc)
                        success = False
        logger.debug("Конец цикла проверок")
        return success

    def run(self) -> None:
        """Wait between completed passes, including after failed checks."""
        while not self._stopping:
            self.run_once()
            self._wait_interval()

    def _wait_interval(self) -> None:
        # Python resumes sleep after a signal if its handler returns normally.
        deadline = time.monotonic() + self.config.interval_seconds
        while not self._stopping:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            time.sleep(min(remaining, 0.25))
