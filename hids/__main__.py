"""Run the agent in the foreground with python -m hids."""

import argparse
import signal
import sys
from contextlib import ExitStack
from types import FrameType

from hids.config import ConfigError, load_config, validate_config
from hids.logging_setup import setup_logging
from hids.runner import AgentRunner, Check


def main() -> int:
    parser = argparse.ArgumentParser(description="Агент HIDS для Linux")
    parser.add_argument("--config", default="config/hids.toml", help="Путь к TOML-файлу")
    parser.add_argument("--once", action="store_true", help="Выполнить один цикл и выйти")
    args = parser.parse_args()

    try:
        config = validate_config(load_config(args.config))
    except ConfigError as exc:
        print(f"Ошибка конфигурации: {exc}", file=sys.stderr)
        return 2

    logger = setup_logging(config)
    checks: dict[str, Check] = {}
    runner = AgentRunner(config, checks, on_event=print)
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
