"""Temporarily listen on an unexpected TCP/IPv4 loopback port in the HIDS lab."""

import argparse
import os
import socket
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from ipaddress import IPv4Address
from pathlib import Path

from hids.config import ConfigError
from hids.ports.listeners import Tcp4Listener
from scripts.setup_lab import load_lab


@contextmanager
def simulate_port(root: Path) -> Iterator[Tcp4Listener]:
    """Keep the selected socket bound until the caller leaves the context."""
    ports = load_lab(root).ports
    if ports is None:
        raise ValueError("В лабораторной конфигурации отсутствует секция [ports]")

    # A listener recorded during setup may have closed, freeing an allowed port.
    for _ in range(10):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.bind(("127.0.0.1", 0))
            address, port = server.getsockname()
            listener = Tcp4Listener(IPv4Address(address), port)
            if listener in ports.allowed_listeners:
                continue
            server.listen(1)
            yield listener
            return
    raise RuntimeError("Не удалось выбрать порт вне allowed_listeners за 10 попыток")


def main() -> int:
    parser = argparse.ArgumentParser(description="Временно открыть TCP-порт на 127.0.0.1")
    parser.add_argument("--lab", type=Path, default=os.environ.get("HIDS_LAB"),
                        help="Каталог scripts.setup_lab (по умолчанию HIDS_LAB)")
    parser.add_argument("--duration", type=int, default=10, help="Длительность в секундах (1–300)")
    args = parser.parse_args()
    if args.lab is None:
        parser.error("Укажите --lab или задайте HIDS_LAB через scripts.setup_lab")
    if not 1 <= args.duration <= 300:
        parser.error("--duration должен быть от 1 до 300 секунд")

    try:
        with simulate_port(args.lab) as listener:
            print(f"LISTEN {listener.address}:{listener.port} на {args.duration} с", flush=True)
            time.sleep(args.duration)
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, ConfigError, RuntimeError) as exc:
        print(f"Ошибка симуляции TCP: {exc}", file=sys.stderr)
        return 1
    print("Тестовый TCP-сокет закрыт")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
