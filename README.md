# HIDS для Linux

Учебный проект лёгкого агента обнаружения вторжений на хосте.
Целевая среда разработки и проверки — Ubuntu в WSL2.

Сейчас доступны загрузка и проверка конфигурации, а также служебное логирование.
Запуск агента и сборка библиотек появятся
на следующих этапах.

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

## Проверка каркаса

Выполните из корня проекта в Ubuntu под WSL2.

```bash
python3 -B -c 'import hids; print(hids.__file__)'
git check-attr text eol -- README.md hids/__init__.py
```

Первая команда должна вывести путь к локальному `hids/__init__.py`.
Для обоих файлов Git должен показать `text: auto` и `eol: lf`.
