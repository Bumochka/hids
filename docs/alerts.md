# Журнал алертов

[К обзору проекта](../README.md) · Команды выполняются из корня проекта в Bash под Ubuntu.

## Настройки алертов

Секция `[alerts]` необязательна. Без неё `config.alerts` равен `None`.
Все события идут в stdout, служебные сообщения в stderr. При наличии
`[alerts]` Runner дополнительно передаёт события в `AlertManager`.
Порог и дедупликация действуют только на файл. Первый прошедший фильтр
алерт создаёт журнал. Команда `--init-baseline` завершается до запуска проверок.

```toml
[alerts]
file = "/tmp/hids-logs/alerts.jsonl"
min_severity = "INFO"
dedup_seconds = 0
```

| Параметр | Назначение |
| --- | --- |
| `file` | Обязательный абсолютный путь Linux к журналу JSON Lines |
| `min_severity` | Минимальная критичность для журнала. По умолчанию `INFO`. Также допустимы `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `dedup_seconds` | Целое число секунд подавления повторных алертов. По умолчанию 0, подавление отключено |

Порог алертов независим от `agent.log_level`. Путь к журналу должен отличаться
от `logs.auth_log` и находиться вне файлов, контролируемых FIM. Иначе запись
алерта может сама вызвать событие изменения файла. Для каталогов учитывается
`fim.recursive`. Валидатор сравнивает пути без обращения к файловой системе,
поэтому не выявляет совпадения через символические и жёсткие ссылки.
CLI дополнительно проверяет совпадение с файлом конфигурации и эталоном FIM.
Выделите журналу отдельный путь и не перенаправляйте туда stdout.

При ошибке записи Runner сообщает о ней в stderr, продолжает обработку
событий и отмечает цикл как неуспешный. Неудачная запись не попадает
в кеш дедупликации. Очереди повторной доставки нет. Новая попытка возможна,
если детектор снова выдаст событие.

```bash
python3 -B -m unittest discover -s tests -p 'test_alerts_config.py' -v
```

## Проверка журнала алертов в Ubuntu

Запустите из корня проекта в одном терминале. Изменение файла создаёт
событие HIGH, появление нового файла даёт LOW. В stdout будут оба события,
в журнале за первые несколько циклов останется одна запись HIGH.

```bash
lab=$(mktemp -d)
mkdir "$lab/watched"
echo original > "$lab/watched/a"
cat > "$lab/hids.toml" <<EOF
[agent]
interval_seconds = 1
[fim]
directories = ["$lab/watched"]
[alerts]
file = "$lab/alerts.jsonl"
min_severity = "HIGH"
dedup_seconds = 60
EOF
agent=(python3 -B -m hids --config "$lab/hids.toml" --baseline "$lab/baseline.json")
"${agent[@]}" --init-baseline
echo changed > "$lab/watched/a"
touch "$lab/watched/b"
"${agent[@]}"
```

Через 3–5 секунд нажмите Ctrl+C и в том же терминале проверьте журнал.

```bash
wc -l "$lab/alerts.jsonl"
python3 -m json.tool --json-lines "$lab/alerts.jsonl"
```

## Фильтрация алертов по критичности

`SeverityFilter(config.alerts).allows(event)` возвращает `True`, если уровень
события равен `alerts.min_severity` или выше. Порядок задаётся объявлением
`Severity` от `INFO` через `LOW`, `MEDIUM`, `HIGH` до `CRITICAL`.
Сравнение строк по алфавиту дало бы неверный результат для `CRITICAL` и `HIGH`.

Пример с порогом `MEDIUM` выводит `MEDIUM`, `HIGH` и `CRITICAL`. Фильтр
не создаёт файлов и не подавляет повторные события.

```bash
python3 -B - <<'PY'
from pathlib import Path
from hids.alerts.filters import SeverityFilter
from hids.config import AlertsConfig
from hids.events import SecurityEvent, Severity

config = AlertsConfig(Path("/tmp/alerts.jsonl"), min_severity=Severity.MEDIUM)
gate = SeverityFilter(config)
for level in Severity:
    event = SecurityEvent(source="test", event_type="sample", severity=level, message="Проверка")
    if gate.allows(event):
        print(level.value)
PY
python3 -B -m unittest discover -s tests -p 'test_alert_filters.py' -v
```

## Подавление повторных алертов

`AlertDeduplicator(config, emit)` вызывает переданный обработчик `emit(event)`
для первого события и возвращает `True`. До истечения `dedup_seconds` после
успешной обработки одинаковые события возвращают `False` без вызова обработчика.
Повторы не продлевают окно. На точной границе интервала событие проходит.
При нулевом интервале проходят все события. Исключение обработчика передаётся
вызывающему коду, поэтому после ошибки записи можно сразу повторить попытку.

Отпечаток SHA-256 строится по JSON с отсортированными ключами. Исключается
только верхнее поле `timestamp`. Изменение критичности, сообщения, хеша файла
или `details.log_timestamp` создаёт другой отпечаток. Повторное появление
той же привязки TCP внутри окна может быть подавлено даже после закрытия порта.

Используйте один экземпляр для последовательной обработки событий.
Время измеряется через `time.monotonic()`. История хранится в памяти.
При следующем обращении удаляются просроченные записи. При превышении
4096 отпечатков удаляется старейший, поэтому его повтор может пройти раньше.
После перезапуска история пуста. Каждый запуск с `--once` начинает новое окно.

Пример без записи на диск

```bash
python3 -B - <<'PY'
from pathlib import Path
from hids.alerts.dedup import AlertDeduplicator
from hids.config import AlertsConfig
from hids.events import SecurityEvent, Severity

config = AlertsConfig(Path("/tmp/alerts.jsonl"), dedup_seconds=60)
sent = []
dedup = AlertDeduplicator(config, sent.append)
for port in (8080, 8080, 9090):
    event = SecurityEvent(source="ports", event_type="unexpected_tcp_listener",
                          severity=Severity.MEDIUM, message="Тестовое событие",
                          details={"local_address": "127.0.0.1", "local_port": port})
    print(port, dedup.emit_if_new(event))
assert len(sent) == 2
PY
python3 -B -m unittest discover -s tests -p 'test_alert_dedup.py' -v
```

Для записи в файл передайте `writer.write` вместо `sent.append` и вызывайте
`dedup.emit_if_new(event)` после проверки `gate.allows(event)`.

## Запись алертов в JSON Lines

`JsonlAlertWriter(config.alerts).write(event)` дописывает одно событие
`SecurityEvent` в UTF-8 с завершающим LF. Вызывайте его при наличии секции
`[alerts]`. Модуль записи использует только `file`. Для применения порога
передавайте ему только события, прошедшие проверку `gate.allows(event)`.
В составе агента за этот порядок отвечает `AlertManager`.

Пример для Ubuntu WSL2 создаёт временный журнал, проверяет две записи
и автоматически удаляет временный каталог.

```bash
python3 -B - <<'PY'
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from hids.alerts.writer import JsonlAlertWriter
from hids.config import AlertsConfig
from hids.events import SecurityEvent, Severity

with TemporaryDirectory() as lab:
    path = Path(lab) / "logs" / "alerts.jsonl"
    writer = JsonlAlertWriter(AlertsConfig(path))
    for port in (8080, 9090):
        writer.write(SecurityEvent(
            source="ports", event_type="unexpected_tcp_listener",
            severity=Severity.MEDIUM, message="Тестовое событие",
            details={"local_address": "127.0.0.1", "local_port": port},
        ))
    with path.open(encoding="utf-8") as stream:
        rows = [json.loads(line) for line in stream]
    assert [row["details"]["local_port"] for row in rows] == [8080, 9090]
    print(oct(path.stat().st_mode & 0o777), len(rows))
PY
python3 -B -m unittest discover -s tests -p 'test_alert_writer.py' -v
```

Для журнала используйте доверенный каталог в файловой системе Ubuntu.
При первой записи недостающие каталоги создаются с режимом `0700`, файл
с `0600` с учётом umask. При каждом вызове модуль заново открывает путь
без перехода по символическим ссылкам. Он принимает только обычный файл
с одной жёсткой ссылкой, владельцем с эффективным UID агента и правами
`0600`. Права существующих файлов и каталогов не меняются.

При конфликте блокировки `flock` вызов сразу выдаёт `BlockingIOError`.
Другие ошибки файловой системы передаются вызывающему коду как `OSError`.
Если запись прервалась после части строки, проверьте журнал вручную.
Модуль отклоняет дозапись, когда в конце непустого файла нет LF.
Содержимое старых JSON-объектов не проверяется. Запись без `fsync` не
гарантирует сохранность последних событий при внезапном отключении питания.
