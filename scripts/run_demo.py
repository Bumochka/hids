"""Exercise all four HIDS monitors in one fresh lab and verify the journal."""

import argparse
import json
import signal
import sys
from pathlib import Path

from hids.config import ConfigError
from hids.fim.monitor import FimMonitor
from hids.logs.monitor import SSHMonitor
from hids.native import NativeLibraryError
from hids.ports.monitor import PortMonitor
from hids.processes.monitor import ProcessMonitor
from hids.runner import AgentRunner
from scripts.setup_lab import create_lab, load_lab
from scripts.simulate_fim import simulate_fim
from scripts.simulate_port import simulate_port
from scripts.simulate_process import simulate_process
from scripts.simulate_ssh import simulate_ssh


def verify_alerts(journal: Path, expected: dict[str, dict[str, str | int]]) -> None:
    """Match the actual lab targets, ignoring unrelated listeners on the host."""
    missing = expected.copy()
    with journal.open(encoding="utf-8") as stream:
        for line in stream:
            alert = json.loads(line)
            if not isinstance(alert, dict) or not isinstance(alert.get("details"), dict):
                raise ValueError("Некорректная запись в alerts.jsonl")
            kind = alert.get("event_type")
            if not isinstance(kind, str):
                raise ValueError("Не указан тип события в alerts.jsonl")
            if kind in missing and all(alert["details"].get(k) == v
                                       for k, v in missing[kind].items()):
                print(f'  [{alert.get("severity")}] {kind}')
                del missing[kind]
    if missing:
        raise RuntimeError("В журнале отсутствуют события для целей демонстрации: "
                           + ", ".join(missing))


def run_demo() -> None:
    root = create_lab()
    print(f"Лаборатория: {root}", flush=True)
    config = load_lab(root)
    if (config.fim is None or config.logs is None or config.processes is None
            or config.ports is None or config.alerts is None):
        raise ValueError("Для демонстрации нужны четыре монитора и журнал алертов")
    checks = {
        "fim": FimMonitor(config.fim, root / "baseline.json").check,
        "logs": SSHMonitor(config.logs).check,
        "processes": ProcessMonitor(config.processes).check,
        "ports": PortMonitor(config.ports).check,
    }
    # Report persisted alerts below, after filtering and deduplication.
    runner = AgentRunner(config, checks, on_event=lambda event: None)
    if not runner.run_once():
        raise RuntimeError("Первичный обход завершился с ошибкой")

    simulate_fim(root)
    print("[1/4] FIM — изменён settings.conf, создан unknown.txt, удалён users.txt")
    attempts = simulate_ssh(root)
    print(f"[2/4] SSH — синтетических отказов в auth.log: {attempts}")
    with simulate_process(root) as child, simulate_port(root) as listener:
        print(f"[3/4] Процесс — {root.name}, PID {child.pid}")
        print(f"[4/4] TCP — LISTEN {listener.address}:{listener.port}", flush=True)
        if not runner.run_once():
            raise RuntimeError("Проверка после симуляции завершилась с ошибкой")

    watched = root / "watched"
    expected = {
        "file_modified": {"path": str(watched / "settings.conf")},
        "file_created": {"path": str(watched / "unknown.txt")},
        "file_deleted": {"path": str(watched / "users.txt")},
        "ssh_failed_logins": {"source_ip": "192.0.2.15", "attempts": attempts},
        "watched_process_detected": {"name": root.name, "pid": child.pid},
        "unexpected_tcp_listener": {"local_address": "127.0.0.1", "local_port": listener.port},
    }
    print(f"Журнал: {config.alerts.file}")
    verify_alerts(config.alerts.file, expected)
    print(f"Подтверждено событий: {len(expected)}/{len(expected)}")


def main() -> int:
    argparse.ArgumentParser(description="Демонстрация четырёх мониторов HIDS").parse_args()

    def stop(signum, frame):
        raise SystemExit(128 + signum)

    previous = signal.signal(signal.SIGTERM, stop)
    try:
        run_demo()
    except KeyboardInterrupt:
        return 130
    except NativeLibraryError as exc:
        print(f"{exc}. Выполните make native и повторите запуск", file=sys.stderr)
        return 1
    except (OSError, ValueError, ConfigError, RuntimeError) as exc:
        print(f"Ошибка демонстрации: {exc}", file=sys.stderr)
        return 1
    finally:
        signal.signal(signal.SIGTERM, previous)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
