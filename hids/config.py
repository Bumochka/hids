"""Load and validate the agent configuration."""

import tomllib
from dataclasses import dataclass
from pathlib import Path
from threading import TIMEOUT_MAX
from typing import Any


class ConfigError(Exception):
    """The configuration could not be read, parsed or validated."""


@dataclass(frozen=True)
class AgentConfig:
    """Validated settings from the [agent] table."""

    interval_seconds: int
    log_level: str = "INFO"

    def __post_init__(self) -> None:
        # bool is a subclass of int, but TOML booleans are not intervals.
        if type(self.interval_seconds) is not int or self.interval_seconds < 1:
            raise ConfigError("agent.interval_seconds должен быть целым числом больше нуля")
        if self.interval_seconds > TIMEOUT_MAX:
            raise ConfigError(f"agent.interval_seconds превышает предел ожидания {int(TIMEOUT_MAX)} с")
        if self.log_level not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
            raise ConfigError(
                "agent.log_level должен быть DEBUG, INFO, WARNING, ERROR или CRITICAL"
            )


def load_config(path: str | Path) -> dict[str, Any]:
    """Read TOML without applying defaults or validating agent settings."""
    path = Path(path)
    try:
        with path.open("rb") as stream:
            return tomllib.load(stream)
    except OSError as exc:
        raise ConfigError(f"Не удалось прочитать {path}: {exc.strerror}") from exc
    except UnicodeDecodeError as exc:
        raise ConfigError(f"Файл {path} должен быть в кодировке UTF-8") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Ошибка TOML в {path}: {exc}") from exc


def validate_config(data: dict[str, Any]) -> AgentConfig:
    """Validate a parsed TOML document and return immutable agent settings."""
    for key in data:
        if key != "agent":
            raise ConfigError(f"Неизвестный ключ верхнего уровня: {key}")

    if "agent" not in data:
        raise ConfigError("Отсутствует обязательная секция [agent]")
    agent = data["agent"]
    if not isinstance(agent, dict):
        raise ConfigError("Ожидалась таблица [agent]")

    for key in agent:
        if key not in ("interval_seconds", "log_level"):
            raise ConfigError(f"Неизвестный параметр: agent.{key}")
    if "interval_seconds" not in agent:
        raise ConfigError("Отсутствует обязательный параметр agent.interval_seconds")

    return AgentConfig(**agent)
