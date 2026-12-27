"""Periodic TCP/IPv4 listener check for AgentRunner."""

from collections.abc import Iterator

from hids.config import PortsConfig
from hids.events import SecurityEvent
from hids.native import NativeLibraryError, list_tcp4_sockets
from hids.ports.detector import PortDetector
from hids.ports.listeners import extract_tcp4_listeners
from hids.runner import CheckError


class PortMonitor:
    def __init__(self, config: PortsConfig) -> None:
        self.detector = PortDetector(config)

    def check(self) -> Iterator[SecurityEvent]:
        try:
            snapshot = list_tcp4_sockets()
        except NativeLibraryError as exc:
            raise CheckError(
                f"{exc}. Выполните make native и перезапустите агент"
            ) from exc
        except OSError as exc:
            raise CheckError(f"Не удалось прочитать /proc/net/tcp: {exc}") from exc

        yield from self.detector.process(extract_tcp4_listeners(snapshot))
