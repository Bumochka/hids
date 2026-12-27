"""Load and validate the agent configuration."""

import tomllib
from dataclasses import dataclass
from ipaddress import IPv4Address
from pathlib import Path
from threading import TIMEOUT_MAX
from typing import Any

from hids.events import Severity
from hids.ports.listeners import Tcp4Listener


class ConfigError(Exception):
    """The configuration could not be read, parsed or validated."""


def _validate_linux_path(path: Path, field: str) -> None:
    if not isinstance(path, Path) or path.root != "/":
        raise ConfigError(f"{field} должен быть абсолютным путём Linux")
    if ".." in path.parts or "\x00" in str(path):
        raise ConfigError(f"{field} содержит '..' или нулевой байт")


@dataclass(frozen=True)
class FimConfig:
    """Linux paths selected for file integrity monitoring."""

    files: tuple[Path, ...] = ()
    directories: tuple[Path, ...] = ()
    recursive: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.recursive, bool):
            raise ConfigError("fim.recursive должен быть true или false")
        seen = set()
        for key, paths in (("files", self.files), ("directories", self.directories)):
            if not isinstance(paths, tuple):
                raise ConfigError(f"fim.{key} должен быть кортежем путей")
            for index, path in enumerate(paths):
                field = f"fim.{key}[{index}]"
                _validate_linux_path(path, field)
                if path in seen:
                    raise ConfigError(f"{field} повторяет путь {path}")
                seen.add(path)
        if not seen:
            raise ConfigError("Укажите хотя бы один путь в fim.files или fim.directories")


def _fim_paths(section: dict[str, Any], key: str) -> tuple[Path, ...]:
    values = section.get(key, [])
    if not isinstance(values, list):
        raise ConfigError(f"fim.{key} должен быть массивом путей")
    paths = []
    for index, value in enumerate(values):
        if not isinstance(value, str) or not value.strip():
            raise ConfigError(f"fim.{key}[{index}] должен быть непустой строкой")
        paths.append(Path(value))
    return tuple(paths)


def _validate_fim(section: Any) -> FimConfig:
    if not isinstance(section, dict):
        raise ConfigError("Ожидалась таблица [fim]")
    for key in section:
        if key not in ("files", "directories", "recursive"):
            raise ConfigError(f"Неизвестный параметр: fim.{key}")
    return FimConfig(
        files=_fim_paths(section, "files"),
        directories=_fim_paths(section, "directories"),
        recursive=section.get("recursive", False),
    )


@dataclass(frozen=True)
class LogsConfig:
    """Authentication log and failed-login detection settings."""

    auth_log: Path
    threshold: int = 5
    window_seconds: int = 60

    def __post_init__(self) -> None:
        _validate_linux_path(self.auth_log, "logs.auth_log")
        if not self.auth_log.name:
            raise ConfigError("logs.auth_log должен указывать на файл")
        for key in ("threshold", "window_seconds"):
            value = getattr(self, key)
            if type(value) is not int or value < 1:
                raise ConfigError(f"logs.{key} должен быть целым числом больше нуля")


def _validate_logs(section: Any) -> LogsConfig:
    if not isinstance(section, dict):
        raise ConfigError("Ожидалась таблица [logs]")
    for key in section:
        if key not in ("auth_log", "threshold", "window_seconds"):
            raise ConfigError(f"Неизвестный параметр: logs.{key}")
    options = section.copy()
    path = options.pop("auth_log", None)
    if not isinstance(path, str) or not path.strip() or path.endswith(("/", "/.")):
        raise ConfigError("logs.auth_log должен содержать путь к файлу журнала")
    return LogsConfig(auth_log=Path(path), **options)


@dataclass(frozen=True)
class ProcessesConfig:
    """Exact, case-sensitive Name values from /proc/<pid>/status."""

    watch_names: tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.watch_names, tuple) or not self.watch_names:
            raise ConfigError("processes.watch_names должен быть непустым кортежем имён")
        seen = set()
        for index, name in enumerate(self.watch_names):
            field = f"processes.watch_names[{index}]"
            if not isinstance(name, str) or not name.strip():
                raise ConfigError(f"{field} должен быть непустой строкой")
            if "/" in name or not name.isprintable():
                raise ConfigError(f"{field} должен содержать печатное имя процесса без '/'")
            # HidsProcessStatus.name holds 64 bytes including the trailing NUL.
            if len(name.encode("utf-8")) > 63:
                raise ConfigError(f"{field} превышает 63 байта в UTF-8")
            if name in seen:
                raise ConfigError(f"{field} повторяет имя {name!r}")
            seen.add(name)


def _validate_processes(section: Any) -> ProcessesConfig:
    if not isinstance(section, dict):
        raise ConfigError("Ожидалась таблица [processes]")
    for key in section:
        if key != "watch_names":
            raise ConfigError(f"Неизвестный параметр: processes.{key}")
    names = section.get("watch_names")
    if not isinstance(names, list) or not names:
        raise ConfigError("processes.watch_names должен быть непустым массивом имён")
    return ProcessesConfig(watch_names=tuple(names))


@dataclass(frozen=True)
class PortsConfig:
    """Exact TCP/IPv4 bindings expected on this host."""

    allowed_listeners: frozenset[Tcp4Listener] = frozenset()

    def __post_init__(self) -> None:
        if not isinstance(self.allowed_listeners, frozenset):
            raise ConfigError("ports.allowed_listeners должен быть frozenset")
        for item in self.allowed_listeners:
            if (not isinstance(item, Tcp4Listener) or not isinstance(item.address, IPv4Address)
                    or type(item.port) is not int or not 1 <= item.port <= 65535):
                raise ConfigError("ports.allowed_listeners содержит некорректную привязку TCP/IPv4")


def _validate_ports(section: Any) -> PortsConfig:
    if not isinstance(section, dict):
        raise ConfigError("Ожидалась таблица [ports]")
    for key in section:
        if key != "allowed_listeners":
            raise ConfigError(f"Неизвестный параметр: ports.{key}")
    values = section.get("allowed_listeners")
    if not isinstance(values, list):
        raise ConfigError("ports.allowed_listeners должен быть массивом строк IPv4:порт")

    listeners = set()
    for index, value in enumerate(values):
        field = f"ports.allowed_listeners[{index}]"
        if not isinstance(value, str) or value.count(":") != 1:
            raise ConfigError(f"{field} должен быть строкой IPv4:порт")
        host, port = value.split(":")
        try:
            address = IPv4Address(host)
        except ValueError as exc:
            raise ConfigError(f"{field} содержит некорректный IPv4-адрес") from exc
        if not (port.isascii() and port.isdecimal() and len(port) <= 5 and 1 <= int(port) <= 65535):
            raise ConfigError(f"{field} должен содержать порт от 1 до 65535")
        listener = Tcp4Listener(address, int(port))
        if listener in listeners:
            raise ConfigError(f"{field} повторяет привязку {listener.address}:{listener.port}")
        listeners.add(listener)
    return PortsConfig(frozenset(listeners))


@dataclass(frozen=True)
class AlertsConfig:
    """Settings for the optional JSON Lines alert file."""

    file: Path
    min_severity: Severity = Severity.INFO
    dedup_seconds: int = 0

    def __post_init__(self) -> None:
        _validate_linux_path(self.file, "alerts.file")
        if not self.file.name:
            raise ConfigError("alerts.file должен указывать на файл")
        if not isinstance(self.min_severity, Severity):
            raise ConfigError("alerts.min_severity должен быть значением Severity")
        if type(self.dedup_seconds) is not int or self.dedup_seconds < 0:
            raise ConfigError("alerts.dedup_seconds должен быть целым числом от нуля")


def _validate_alerts(section: Any) -> AlertsConfig:
    if not isinstance(section, dict):
        raise ConfigError("Ожидалась таблица [alerts]")
    for key in section:
        if key not in ("file", "min_severity", "dedup_seconds"):
            raise ConfigError(f"Неизвестный параметр: alerts.{key}")
    path = section.get("file")
    if not isinstance(path, str) or not path.strip() or path.endswith(("/", "/.")):
        raise ConfigError("alerts.file должен содержать путь к файлу алертов")
    try:
        severity = Severity(section.get("min_severity", Severity.INFO))
    except ValueError as exc:
        choices = ", ".join(level.value for level in Severity)
        raise ConfigError(f"Допустимые значения alerts.min_severity: {choices}") from exc
    return AlertsConfig(Path(path), severity, section.get("dedup_seconds", 0))


@dataclass(frozen=True)
class AgentConfig:
    """Validated agent settings and optional detector configuration."""

    interval_seconds: int
    log_level: str = "INFO"
    fim: FimConfig | None = None
    logs: LogsConfig | None = None
    processes: ProcessesConfig | None = None
    ports: PortsConfig | None = None
    alerts: AlertsConfig | None = None

    def __post_init__(self) -> None:
        if self.fim is not None and not isinstance(self.fim, FimConfig):
            raise ConfigError("Ожидался объект FimConfig для секции [fim]")
        if self.logs is not None and not isinstance(self.logs, LogsConfig):
            raise ConfigError("Ожидался объект LogsConfig для секции [logs]")
        if self.processes is not None and not isinstance(self.processes, ProcessesConfig):
            raise ConfigError("Ожидался объект ProcessesConfig для секции [processes]")
        if self.ports is not None and not isinstance(self.ports, PortsConfig):
            raise ConfigError("Ожидался объект PortsConfig для секции [ports]")
        if self.alerts is not None:
            if not isinstance(self.alerts, AlertsConfig):
                raise ConfigError("Ожидался объект AlertsConfig для секции [alerts]")
            path = self.alerts.file
            if self.logs and path == self.logs.auth_log:
                raise ConfigError("alerts.file совпадает с logs.auth_log")
            if self.fim:
                if path in self.fim.files:
                    raise ConfigError("alerts.file входит в fim.files")
                for directory in self.fim.directories:
                    if (path == directory or path.parent == directory
                            or (self.fim.recursive and directory in path.parents)):
                        raise ConfigError("alerts.file конфликтует с fim.directories")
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
        if key not in ("agent", "fim", "logs", "processes", "ports", "alerts"):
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

    fim = _validate_fim(data["fim"]) if "fim" in data else None
    logs = _validate_logs(data["logs"]) if "logs" in data else None
    processes = _validate_processes(data["processes"]) if "processes" in data else None
    ports = _validate_ports(data["ports"]) if "ports" in data else None
    alerts = _validate_alerts(data["alerts"]) if "alerts" in data else None
    return AgentConfig(**agent, fim=fim, logs=logs, processes=processes, ports=ports, alerts=alerts)
