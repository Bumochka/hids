# HIDS для Linux

Учебный проект лёгкого агента обнаружения вторжений на хосте.
Целевая среда разработки и проверки — Ubuntu в WSL2.

Сейчас доступны загрузка и проверка конфигурации, служебное логирование
и единая модель события. Запуск агента и сборка библиотек появятся позднее.

## Архитектура

Python будет управлять запуском агента, читать конфигурацию, проверять
целостность файлов, анализировать журналы и выводить оповещения в CLI и JSON Lines.
Модули на C будут читать сведения о процессах и слушающих TCP-портах из
`/proc`. Python будет загружать собранные в Linux библиотеки `.so` через `ctypes`.

## Структура

| Каталог | Назначение |
| --- | --- |
| `hids/` | Пакет Python и обёртки для библиотек C |
| `native/` | Исходники и заголовочные файлы C |
| `config/` | Примеры конфигурации |
| `tests/` | Автоматические тесты |
| `scripts/` | Локальные сценарии демонстрации |

## Проверка конфигурации

Требуется Python 3.11 или новее со стандартным модулем `tomllib`.
Функция `load_config` читает файл TOML в UTF-8 и возвращает словарь.
Относительный путь отсчитывается от текущего рабочего каталога.
Функция `validate_config` проверяет словарь и возвращает неизменяемый объект
`AgentConfig`. В секции `[agent]` обязательно задайте `interval_seconds`
целым числом от 1 секунды. Неизвестные секции и параметры вызывают
`ConfigError`, как и неверный тип или значение интервала.

```bash
python3 -c 'from hids.config import load_config, validate_config; print(validate_config(load_config("config/hids.toml")))'
python3 -m unittest discover -s tests -v
```

## Служебные сообщения

В секции `[agent]` параметр `log_level` задаёт минимальный уровень сообщений.
Допустимы `DEBUG`, `INFO` (по умолчанию), `WARNING`, `ERROR` и `CRITICAL`.
Логгер `hids` и его дочерние логгеры пишут в `stderr`. Время указано в UTC.

```bash
python3 - <<'PY'
from hids.config import load_config, validate_config
from hids.logging_setup import setup_logging

config = validate_config(load_config("config/hids.toml"))
logger = setup_logging(config)
logger.debug("Конфигурация загружена")
logger.info("Интервал проверок %d с", config.interval_seconds)
PY
```

## События безопасности

Детектор создаёт `SecurityEvent` с именем источника (`source`), типом события
(`event_type`), критичностью (`severity`) и описанием (`message`).
Критичность задаётся через `Severity` и принимает значения `INFO`, `LOW`,
`MEDIUM`, `HIGH` или `CRITICAL`. Настройка `log_level` относится только
к служебным сообщениям.

Поле `timestamp` фиксирует время создания события в UTC. Время исходной записи
журнала может отличаться. Необязательное поле `details` хранит копию параметров
со строковыми ключами и значениями типов `str`, `int` или `bool`.
Метод `to_dict()` возвращает отдельный словарь для сериализации в JSON.

Пример создаёт событие в памяти без обращения к файлу.

```bash
python3 - <<'PY'
import json
from hids.events import SecurityEvent, Severity

event = SecurityEvent(
    source="fim",
    event_type="file_modified",
    severity=Severity.HIGH,
    message="Изменилось содержимое файла",
    details={"path": "/tmp/hids-demo.txt"},
)
print(json.dumps(event.to_dict(), ensure_ascii=False, indent=2))
PY
```

## Проверка каркаса

Выполните из корня проекта в Ubuntu под WSL2.

```bash
python3 -B -c 'import hids; print(hids.__file__)'
git check-attr text eol -- README.md hids/__init__.py
```

Первая команда должна вывести путь к локальному `hids/__init__.py`.
Для обоих файлов Git должен показать `text: auto` и `eol: lf`.
