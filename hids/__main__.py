"""Run the agent in the foreground with python -m hids."""

import argparse
import sys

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
    logger.info("Запуск HIDS. Интервал между циклами %d с", config.interval_seconds)
    if not checks:
        logger.warning("Детекторы не подключены. Мониторинг не выполняется")
    if args.once:
        success = runner.run_once()
        logger.info("Один цикл завершён")
        return 0 if success else 1
    runner.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
