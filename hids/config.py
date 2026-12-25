"""Load the agent configuration from a UTF-8 TOML file."""

import tomllib
from pathlib import Path
from typing import Any


class ConfigError(Exception):
    """The configuration file could not be read or parsed."""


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
