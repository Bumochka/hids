# Запуск и настройка агента

[К обзору проекта](../README.md) · Команды выполняются из корня проекта в Bash под Ubuntu.

## Запуск в Ubuntu WSL2

Для запуска нужен Python 3.11 или новее. Из корня проекта создайте
изолированный пример в Ubuntu. Используйте один терминал для всех команд.

```bash
lab=$(mktemp -d)
mkdir "$lab/watched"
printf 'original\n' > "$lab/watched/example.txt"
printf '[agent]\ninterval_seconds = 3\n[fim]\ndirectories = ["%s/watched"]\n' "$lab" > "$lab/hids.toml"
agent=(python3 -m hids --config "$lab/hids.toml" --baseline "$lab/baseline.json")
"${agent[@]}" --init-baseline
"${agent[@]}" --once
printf 'changed\n' > "$lab/watched/example.txt"
"${agent[@]}" --once
```

Первая проверка не выдаёт событий. Вторая выдаёт `file_modified`.
Для непрерывной работы запустите агент без `--once`.

```bash
"${agent[@]}"
```

По умолчанию CLI использует `config/hids.toml` и
`~/.local/state/hids/baseline.json`. Для примера из репозитория сначала
подготовьте указанные в TOML цели. Проверьте их состояние и один раз запустите
`python3 -m hids --init-baseline`. Затем используйте `python3 -m hids --once`
или `python3 -m hids`. Если секции `[fim]` нет, детектор FIM отключён.
В конфигурации также включены `[logs]`, `[processes]` и `[ports]`. Укажите
доступный файл журнала и выполните `make native` перед мониторингом.
Для запуска только FIM оставьте секции `[agent]` и `[fim]`.

Инициализация отказывается заменять существующий эталон. Выбирайте отдельный
путь вне контролируемого дерева для каждой области мониторинга. Для смены
эталона проверьте текущее состояние, укажите новый путь через `--baseline`
при инициализации и перезапустите агент с тем же путём. Для публикации нового
файла нужна поддержка жёстких ссылок. Используйте файловую систему Ubuntu.

Первый цикл начинается сразу. После завершения всех проверок агент ждёт
`interval_seconds` секунд. При `log_level = "DEBUG"` видны границы цикла.
Для штатной остановки нажмите Ctrl+C (`SIGINT`) или отправьте процессу
`SIGTERM`. Агент завершит текущую проверку и передачу её событий, затем
выйдет без запуска следующего детектора. Во время паузы флаг остановки
проверяется каждые 250 мс или чаще. Долгая проверка может задержать выход.
При штатной остановке код выхода равен 0. На уровне `INFO` виден сигнал.

Каждая проверка возвращает последовательность объектов `SecurityEvent`.
Runner передаёт их обработчику по мере поступления. В stdout выводится по
одному JSON-объекту на строку, диагностика идёт в stderr. Эталон загружается
один раз при старте. Отклонения от него повторяются в каждом цикле.
В режиме `--once` код 0 означает успешную проверку, в том числе с событиями,
1 — ошибку эталона, проверки или записи алерта, 2 — ошибку аргументов или конфигурации.
При частичной ошибке сканирования доступные события всё равно выводятся.

## Проверка конфигурации

Требуется Python 3.11 или новее со стандартным модулем `tomllib`.
Функция `load_config` читает файл TOML в UTF-8 и возвращает словарь.
Относительный путь отсчитывается от текущего рабочего каталога.
Функция `validate_config` проверяет словарь и возвращает неизменяемый объект
`AgentConfig`. В секции `[agent]` обязательно задайте `interval_seconds`
целым числом от 1 секунды до системного предела ожидания Python
(`threading.TIMEOUT_MAX`). Неизвестные секции и параметры вызывают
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

Метод `to_json_line()` формирует одну строку UTF-8 с завершающим LF.
Агент использует одни и те же байты для stdout и журнала алертов.
Если имя файла Linux содержит байт вне UTF-8, например `0xff`, Python
представляет его через `surrogateescape`. В JSON он записывается как
`\udcff`. В Python на Linux исходные байты пути можно получить через
`os.fsencode(json.loads(line)["details"]["path"])`. Некоторые JSON-парсеры
не поддерживают одиночные суррогаты и могут отклонить такую запись.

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
