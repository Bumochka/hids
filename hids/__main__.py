"""Run the agent in the foreground with python -m hids."""

import argparse
import json
import signal
import sys
from contextlib import ExitStack
from pathlib import Path
from types import FrameType

from hids.config import ConfigError, load_config, validate_config
from hids.events import SecurityEvent
from hids.fim.monitor import FimMonitor, initialize_baseline
from hids.fim.storage import BaselineError
from hids.logging_setup import setup_logging
from hids.logs.monitor import SSHMonitor
from hids.ports.monitor import PortMonitor
from hids.processes.monitor import ProcessMonitor
from hids.runner import AgentRunner, Check


def emit_event(event: SecurityEvent) -> None:
    print(json.dumps(event.to_dict(), ensure_ascii=False), flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Агент HIDS для Linux")
    parser.add_argument("--config", default="config/hids.toml", help="Путь к TOML-файлу")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="Выполнить один цикл и выйти")
    mode.add_argument("--init-baseline", action="store_true", help="Создать эталон FIM и выйти")
    parser.add_argument("--baseline", type=Path, help="Путь к эталону FIM")
    args = parser.parse_args()

    try:
        config = validate_config(load_config(args.config))
    except ConfigError as exc:
        print(f"Ошибка конфигурации: {exc}", file=sys.stderr)
        return 2

    logger = setup_logging(config)
    checks: dict[str, Check] = {}
    if config.alerts is not None and config.alerts.file == Path(args.config).resolve():
        parser.error("alerts.file совпадает с файлом конфигурации")
    if config.fim is None:
        if args.init_baseline or args.baseline is not None:
            parser.error("Для работы с эталоном нужна секция [fim]")
    else:
        path = args.baseline or Path.home() / ".local/state/hids/baseline.json"
        try:
            if config.alerts is not None and config.alerts.file == path.resolve():
                parser.error("alerts.file совпадает с эталоном FIM")
            if args.init_baseline:
                count = initialize_baseline(config.fim, path)
                logger.info("Создан эталон %s. Файлов: %d", path, count)
                return 0
            checks["fim"] = FimMonitor(config.fim, path).check
            logger.info("FIM подключён. Эталон: %s", path)
        except FileExistsError:
            print(f"Эталон уже существует: {path}. Перезапись отменена", file=sys.stderr)
            return 1
        except FileNotFoundError as exc:
            print(f"Ошибка FIM: {exc}. Для создания эталона используйте --init-baseline", file=sys.stderr)
            return 1
        except (BaselineError, OSError) as exc:
            print(f"Ошибка FIM ({path}): {exc}", file=sys.stderr)
            return 1
    if config.logs is not None:
        checks["logs"] = SSHMonitor(config.logs).check
    if config.processes is not None:
        checks["processes"] = ProcessMonitor(config.processes).check
        logger.info("Подключён мониторинг процессов. Имён: %d", len(config.processes.watch_names))
    if config.ports is not None:
        checks["ports"] = PortMonitor(config.ports).check
        logger.info("Подключён мониторинг TCP/IPv4. Разрешённых привязок: %d",
                    len(config.ports.allowed_listeners))

    if config.alerts is not None:
        logger.info("Журнал алертов: %s, порог %s, интервал дедупликации %d с",
                    config.alerts.file, config.alerts.min_severity, config.alerts.dedup_seconds)
    runner = AgentRunner(config, checks, on_event=emit_event)
    shutdown_signal = None

    def request_shutdown(signum: int, frame: FrameType | None) -> None:
        nonlocal shutdown_signal
        shutdown_signal = signum
        runner.stop()

    with ExitStack() as handlers:
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous = signal.signal(sig, request_shutdown)
            handlers.callback(signal.signal, sig, previous)

        logger.info("Запуск HIDS. Интервал между циклами %d с", config.interval_seconds)
        if not checks:
            logger.warning("Детекторы не подключены. Мониторинг не выполняется")
        status = 0
        if args.once:
            status = 0 if runner.run_once() else 1
        else:
            runner.run()

        if shutdown_signal is not None:
            logger.info("Агент остановлен по %s", signal.Signals(shutdown_signal).name)
        elif args.once:
            logger.info("Один цикл завершён")
        return status


if __name__ == "__main__":
    raise SystemExit(main())
