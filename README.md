# HIDS для Linux

Учебный проект лёгкого агента обнаружения вторжений на хосте.
Целевая среда разработки и проверки — Ubuntu в WSL2.

Агент проверяет целостность файлов по SHA-256, отслеживает неудачные
входы SSH в текстовом журнале, обнаруживает процессы по имени и
сообщает о слушающих TCP/IPv4-портах вне списка разрешённых.
События выводятся в формате JSON Lines.

## Демонстрация всех четырёх мониторов

В Ubuntu WSL2 из корня проекта выполните одну команду. Нужны Python 3.11+,
GCC и Make. Отдельно запускать агент или задавать `HIDS_LAB` не требуется.

```bash
make native && python3 -B -m scripts.run_demo
```

Каждый запуск создаёт новую лабораторию в `/tmp`. Первый обход
`AgentRunner.run_once()` устанавливает позицию чтения лабораторного
`auth.log`. Затем скрипт меняет три файла, добавляет синтетические записи
об отказах SSH, запускает дочерний процесс и открывает порт на `127.0.0.1`.
Второй обход того же агента выполняется, пока процесс и сокет активны.
После обхода скрипт завершает дочерний процесс и закрывает сокет.

Строка `Подтверждено событий: 6/6` означает, что в `alerts.jsonl` найдены
три события FIM и по одному событию SSH, процесса и TCP. Скрипт сверяет
пути файлов, IP и число отказов, имя и PID процесса, адрес и номер порта.
Посторонние события могут попасть в журнал и не учитываются в результате.
При ошибке обхода или отсутствии ожидаемого события код выхода равен 1.
Лаборатория остаётся в `/tmp` для разбора. Путь к ней печатается при запуске.

## Лаборатория для демонстрации в Ubuntu WSL2

Из корня проекта в Bash выполните команды ниже. Нужны Python 3.11+,
GCC и Make. Команда подготовки выводит в stdout только путь к новому
каталогу. Подстановка команды запоминает этот путь без ручного копирования.

```bash
make native &&
HIDS_LAB=$(python3 -B -m scripts.setup_lab) &&
export HIDS_LAB &&
printf 'Лаборатория: %s\n' "$HIDS_LAB"
```

После успешной подготовки в том же терминале проверьте настройки и запустите
один цикл. Эталон уже создан.

```bash
cat "${HIDS_LAB:?}/hids.toml"
agent=(python3 -B -m hids --config "${HIDS_LAB:?}/hids.toml" --baseline "$HIDS_LAB/baseline.json")
"${agent[@]}" --once
```

Для непрерывной работы выполните `"${agent[@]}"`. Остановка по Ctrl+C.
Переменная и массив доступны в текущей оболочке Bash. В новом терминале
переменную потребуется задать по пути, напечатанному при подготовке.

Каждый запуск подготовки создаёт отдельный каталог `/tmp/hids-…` с правами
`0700`. Успешно созданный каталог остаётся после выхода агента, чтобы можно
было изучить результаты. Содержимое `/tmp` может исчезнуть после перезапуска.

| Путь в лаборатории | Назначение |
| --- | --- |
| `hids.toml` | Настройки четырёх проверок с интервалом 2 с |
| `watched/settings.conf`, `watched/users.txt` | Тестовые файлы FIM |
| `baseline.json` | Эталон двух исходных файлов вне наблюдаемого каталога |
| `auth.log` | Пустой журнал для синтетических записей SSH, порог 3 за 60 с |
| `alerts.jsonl` | Появляется при первом алерте, порог INFO, дедупликация 60 с |

Изолированы файлы лаборатории. Процессы и сокеты видны в обычном окружении
WSL. Имя наблюдаемого процесса совпадает с именем каталога лаборатории.
Текущие слушающие привязки TCP/IPv4 при подготовке добавляются в локальный
список разрешённых, чтобы уменьшить фоновый шум. Это допущение только для
демонстрации. Новые службы в WSL могут вызвать события. Скрипт не меняет
`config/hids.toml`, системные журналы или настройки служб.

## Демонстрация FIM

Выполните из корня проекта в одном терминале Bash. Блок создаёт новую
лабораторию, меняет только тестовые файлы и запускает один цикл агента.

```bash
make native &&
HIDS_LAB=$(python3 -B -m scripts.setup_lab) &&
export HIDS_LAB &&
python3 -B -m scripts.simulate_fim &&
python3 -B -m hids --config "$HIDS_LAB/hids.toml" --baseline "$HIDS_LAB/baseline.json" --once
```

Для уже подготовленной чистой лаборатории используйте
`python3 -B -m scripts.simulate_fim --lab "${HIDS_LAB:?}"`.
Если агент запущен непрерывно, дождитесь следующего цикла проверки.
Симулятор не меняет эталон и не записывает события. Агент сам обнаруживает
отклонения от исходных SHA-256 и сохраняет их в журнал.

| Файл в `watched/` | Изменение | Событие | Уровень |
| --- | --- | --- | --- |
| `settings.conf` | `debug=false` заменено на `debug=true` | `file_modified` | HIGH |
| `unknown.txt` | Создан новый файл | `file_created` | LOW |
| `users.txt` | Удалён исходный тестовый файл | `file_deleted` | HIGH |

Показать только события FIM из лабораторного журнала можно так

```bash
python3 -B - "${HIDS_LAB:?}/alerts.jsonl" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    for line in stream:
        event = json.loads(line)
        if event["source"] == "fim":
            print(event["severity"], event["event_type"], event["details"]["path"])
PY
```

Сценарий рассчитан на один запуск в свежей лаборатории. Перед изменениями
он проверяет конфигурацию FIM, эталон, состав каталога и исходное содержимое
файлов. Если файлы уже изменены, создайте новую лабораторию. Изменения
трёх файлов выполняются последовательно. При сбое в середине сценария
часть изменений может сохраниться.

## Демонстрация неудачных SSH-входов

Симулятор добавляет синтетические записи OpenSSH в существующий
`auth.log` лаборатории. Сетевых подключений нет. Настоящий SSH-сервер
и доступ к системному журналу не нужны.

В первом терминале Ubuntu из корня проекта запустите агент в непрерывном
режиме. Bash напечатает готовую команду с путём для второго терминала.

```bash
make native &&
HIDS_LAB=$(python3 -B -m scripts.setup_lab) &&
export HIDS_LAB &&
printf 'Для второго терминала: python3 -B -m scripts.simulate_ssh --lab %q\n' "$HIDS_LAB" &&
python3 -B -m hids --config "$HIDS_LAB/hids.toml" --baseline "$HIDS_LAB/baseline.json"
```

Дождитесь сообщения «Начато наблюдение за журналом SSH». Затем во втором
терминале из того же каталога проекта выполните напечатанную команду,
начиная с `python3`. Если в этой оболочке уже задан путь к той же лаборатории,
достаточно `python3 -B -m scripts.simulate_ssh`.

При первом открытии журнала агент пропускает старые записи. Запуск
`--once` после симуляции пропустит всю серию. Дождитесь в первом терминале
события `ssh_failed_logins` уровня `HIGH`, затем нажмите Ctrl+C. В нём же
проверьте журнал и алерт.

```bash
cat "${HIDS_LAB:?}/auth.log"
grep -F 'ssh_failed_logins' "$HIDS_LAB/alerts.jsonl"
```

Скрипт добавляет `logs.threshold` строк с одной временной меткой UTC,
пользователем `alice` и адресом `192.0.2.15`. По умолчанию это 3 отказа
за окно 60 секунд. Серия должна помещаться в один блок чтения журнала
(256 КиБ). Повторный запуск в том же окне добавит строки, но новый алерт
для того же IP появится только после повторного достижения порога снизу.

Скрипт проверяет конфигурацию и эталон лаборатории. Он отклоняет подмену
пути, ссылки, файл с правами, отличными от `0600`, и незавершённую последнюю
строку. Отсутствующий журнал не создаётся.

```bash
python3 -B -m unittest discover -s tests -p 'test_simulate_ssh.py' -v
```

## Демонстрация наблюдаемого процесса

В первом терминале Ubuntu из корня проекта выполните

```bash
make native &&
HIDS_LAB=$(python3 -B -m scripts.setup_lab) &&
export HIDS_LAB &&
printf 'Для второго терминала: python3 -B -m scripts.simulate_process --lab %q\n' "$HIDS_LAB" &&
python3 -B -m hids --config "$HIDS_LAB/hids.toml" --baseline "$HIDS_LAB/baseline.json"
```

После запуска агента во втором терминале той же Ubuntu из корня проекта
выполните напечатанную команду, начиная с `python3`. Если в оболочке уже
задана переменная `HIDS_LAB` для этой лаборатории, достаточно команды

```bash
python3 -B -m scripts.simulate_process
```

Симулятор проверяет лабораторию и запускает дочерний Python через временную
ссылку на текущий интерпретатор вне `watched/`. Дочерний процесс спит
10 секунд. Параметр `--duration` принимает целое число секунд от 1 до 300.
Выберите длительность больше интервала проверки, чтобы агент успел
увидеть процесс. Симулятор сверяет имя с `/proc/<PID>/comm` и печатает
имя, PID и PPID. Агент получает эти данные через `/proc/<PID>/status`.

В первом терминале ожидается одно событие `watched_process_detected`
уровня INFO с тем же PID. После завершения симулятора остановите агент
через Ctrl+C и проверьте журнал в первом терминале.

```bash
grep -F 'watched_process_detected' "${HIDS_LAB:?}/alerts.jsonl"
python3 -B -m unittest discover -s tests -p 'test_simulate_process.py' -v
```

При обычном завершении, Ctrl+C или SIGTERM симулятор дожидается завершения
своего дочернего процесса и удаляет временный каталог со ссылкой.
При принудительном SIGKILL очистка каталога не гарантируется.

## Демонстрация локального TCP-порта

В первом терминале Ubuntu из корня проекта запустите агент. Команда
подготовки напечатает строку для второго терминала с путём к этой лаборатории.

```bash
make native &&
HIDS_LAB=$(python3 -B -m scripts.setup_lab) &&
export HIDS_LAB &&
printf 'Для второго терминала: python3 -B -m scripts.simulate_port --lab %q\n' "$HIDS_LAB" &&
python3 -B -m hids --config "$HIDS_LAB/hids.toml" --baseline "$HIDS_LAB/baseline.json"
```

После запуска агента во втором терминале той же Ubuntu из корня проекта
выполните напечатанную команду, начиная с `python3`. Если в этой оболочке
уже задана переменная `HIDS_LAB` для той же лаборатории, достаточно команды

```bash
python3 -B -m scripts.simulate_port
```

Симулятор привязывает IPv4-сокет к `127.0.0.1` с портом 0. Linux выбирает
свободный порт. Если точная привязка уже есть в `ports.allowed_listeners`,
скрипт закрывает сокет и повторяет выбор, всего до 10 попыток. После
`listen()` скрипт печатает выбранный адрес и порт. Он не вызывает `accept()`
и не обменивается данными с клиентами.

По умолчанию сокет слушает 10 секунд. Параметр `--duration` принимает
целое число секунд от 1 до 300. Оставьте время хотя бы на два обхода агента.
При выходе из контекстного менеджера, включая Ctrl+C, сокет закрывается.

В первом терминале найдите событие `unexpected_tcp_listener` уровня `MEDIUM`
с указанным портом. Пока сокет непрерывно виден, повторных событий для него
быть не должно. После завершения симулятора остановите агент через Ctrl+C
и проверьте журнал в первом терминале.

```bash
grep -F 'unexpected_tcp_listener' "${HIDS_LAB:?}/alerts.jsonl"
python3 -B -m unittest discover -s tests -p 'test_simulate_port.py' -v
```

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

## FIM — выбор файлов и каталогов

В конфигурации можно опустить секцию `[fim]`. Тогда `config.fim` равен
`None`. Если секция есть, укажите хотя бы один файл или каталог.

```toml
[fim]
files = ["/tmp/hids-demo/settings.conf"]
directories = ["/tmp/hids-demo/watched"]
recursive = false
```

Оба списка по умолчанию пусты. Параметр `recursive` задаёт обход вложенных
каталогов для всех целей из `directories`. По умолчанию он выключен.
Используйте абсолютные пути Linux без компонентов `..`. Для файлов на
диске D в WSL путь начинается с `/mnt/d/`. Повтор одного пути внутри списка
или между списками вызывает `ConfigError`.

Валидатор возвращает кортежи объектов `Path`. Он не обращается к целям,
поэтому создавать их для проверки конфигурации не требуется.

```bash
python3 -c 'from hids.config import load_config, validate_config; print(validate_config(load_config("config/hids.toml")).fim)'
```

## FIM — снимок в памяти

`build_baseline(config.fim)` принимает настроенный объект `FimConfig`.
Он возвращает два доступных только для чтения отображения с ключами `Path`.
В `hashes` находятся SHA-256 обычных файлов, в `errors` — описания ошибок.
Множество `missing` выделяет среди ошибок пути с `FileNotFoundError`.
Если есть ошибки, снимок неполный. Проверяйте их перед использованием
снимка как эталона. Пустой доступный каталог не создаёт записей.

Сканер учитывает скрытые файлы и хеширует каждый абсолютный путь один раз.
При обходе он пропускает символические ссылки и специальные файлы.
Ссылка в явно заданном пути, в том числе в родительском каталоге,
считается ошибкой. Сканирование не является атомарным снимком файловой системы.

Пример из корня проекта читает каталог `config` напрямую.

```bash
python3 - <<'PY'
from pathlib import Path
from hids.config import FimConfig
from hids.fim.scanner import build_baseline

result = build_baseline(FimConfig(directories=(Path.cwd() / "config",)))
for path, digest in result.hashes.items():
    print(digest, path)
for path, error in result.errors.items():
    print("Ошибка", path, error)
PY
```

## FIM — сохранение и загрузка эталона

Модуль `hids.fim.storage` хранит JSON с полями `version` (1), `algorithm`
(`sha256`) и `hashes` (абсолютный путь файла и его хеш). Выберите существующий
доверенный каталог вне контролируемого дерева. В WSL для этого подходит
закрытый каталог в домашней директории Ubuntu.

`save_baseline(snapshot, path)` отклоняет снимок с ошибками сканирования.
Полный пустой снимок допустим. Функция записывает временный файл в том же
каталоге, вызывает `fsync` и атомарно заменяет целевой файл. Повторный вызов
перезаписывает эталон. Сохраняйте его только после проверки исходного состояния.

`load_baseline(path)` возвращает снимок без повторного чтения контролируемых
файлов. Нарушение формата вызывает `BaselineError`, ошибки файловой системы
передаются как `OSError`, включая `FileNotFoundError`. Проверка формата
не обнаружит подмену одного корректно записанного хеша другим.

Пример для Ubuntu из корня проекта использует отдельный временный каталог.

```bash
export FIM_DEMO_DIR="$(mktemp -d)"
python3 - <<'PY'
import os
from pathlib import Path
from hids.config import FimConfig
from hids.fim.scanner import build_baseline
from hids.fim.storage import save_baseline

snapshot = build_baseline(FimConfig(files=(Path.cwd() / "config/hids.toml",)))
save_baseline(snapshot, Path(os.environ["FIM_DEMO_DIR"]) / "baseline.json")
PY
python3 -c 'import sys; from hids.fim.storage import load_baseline; print(load_baseline(sys.argv[1]))' "$FIM_DEMO_DIR/baseline.json"
```

## FIM — сравнение снимков

`compare_baselines(baseline, current)` возвращает список `SecurityEvent`
в порядке путей. Используйте одинаковые цели и глубину обхода для обоих
снимков. В JSON нет конфигурации, поэтому исключение пути из мониторинга
может выглядеть как удаление. Эталон при сравнении остаётся прежним.

| Событие | Уровень | Поля details |
| --- | --- | --- |
| `file_created` | LOW | `path`, `new_sha256` |
| `file_modified` | HIGH | `path`, `old_sha256`, `new_sha256` |
| `file_deleted` | HIGH | `path`, `old_sha256` |

Сравнение учитывает только путь и содержимое обычного файла. Переименование
даёт удаление и создание. Неполный эталон вызывает `BaselineError`.
При ошибке чтения текущего файла или каталога сравнение пропускает вывод
об удалении затронутых путей. Исключение — подтверждённое отсутствие
(`FileNotFoundError`). Проверяйте `current.errors` отдельно от списка событий.

Пример создаёт временные файлы в Ubuntu и удаляет их при выходе.

```bash
python3 - <<'PY'
from pathlib import Path
from tempfile import TemporaryDirectory
from hids.config import FimConfig
from hids.fim.diff import compare_baselines
from hids.fim.scanner import build_baseline

with TemporaryDirectory() as tmp:
    root = Path(tmp)
    config = FimConfig(directories=(root,))
    (root / "a.txt").write_bytes(b"old")
    (root / "b.txt").touch()
    baseline = build_baseline(config)
    (root / "a.txt").write_bytes(b"new")
    (root / "b.txt").unlink()
    (root / "c.txt").touch()
    current = build_baseline(config)
    for event in compare_baselines(baseline, current):
        print(event.event_type, event.severity.value, event.details["path"])
PY
```

## FIM — вычисление SHA-256

Функция `sha256_file` читает обычный файл блоками по 64 КиБ и возвращает
64 шестнадцатеричных символа. Для сравнения с утилитой Linux выполните
обе команды из корня проекта в Ubuntu.

```bash
python3 -c 'from hids.fim.hashing import sha256_file; print(sha256_file("config/hids.toml"))'
sha256sum config/hids.toml
```

Функция отклоняет символическую ссылку в последнем компоненте пути.
Ссылки в родительских каталогах разрешаются обычным способом.
Ошибки открытия и чтения передаются вызывающему коду как `OSError`.
Хеш отражает прочитанные байты. При одновременной записи в файл
согласованный снимок не гарантируется.

## Настройки мониторинга журнала аутентификации

Секция `[logs]` необязательна и работает независимо от `[fim]`.
Без неё `config.logs` равен `None`. При наличии секции Runner вызывает
`SSHMonitor.check()` каждый цикл. Для запуска только SSH достаточно
`[agent]` и `[logs]`, эталон FIM не нужен.

```toml
[logs]
auth_log = "/tmp/hids-logs/auth.log"
threshold = 5
window_seconds = 60
```

В секции обязателен только `auth_log` — абсолютный путь Linux к файлу
без компонентов `..`. Валидатор не открывает файл и не проверяет его наличие.
Параметры `threshold` и `window_seconds` принимают целые числа от 1.
По умолчанию порог составляет 5 неудачных входов за 60 секунд.
Пауза между проверками задаётся отдельно через `agent.interval_seconds`.

Первое успешное открытие устанавливает позицию в конец журнала. Поэтому
`--once` проверяет доступность журнала и пропускает историю. Для обнаружения
новых событий запустите агент без `--once`. На уровне INFO дождитесь
сообщения «Начато наблюдение за журналом SSH» перед добавлением записей.
Считыватель и детектор сохраняют состояние между циклами в памяти процесса.

При ошибке чтения Runner пишет диагностику в stderr. В непрерывном режиме
он повторит попытку в следующем цикле, остальные проверки продолжатся.
В режиме `--once` ошибка даёт код выхода 1.

Для проверки в одном терминале Ubuntu из корня проекта выполните блок
ниже. Он создаёт отдельный журнал и запускает агент в фоне.

```bash
lab=$(mktemp -d)
touch "$lab/auth.log"
printf '[agent]\ninterval_seconds = 1\n[logs]\nauth_log = "%s/auth.log"\nthreshold = 2\n' "$lab" > "$lab/hids.toml"
python3 -m hids --config "$lab/hids.toml" &
agent_pid=$!
```

После сообщения о начале наблюдения добавьте две синтетические записи.
В stdout появится одно событие `ssh_failed_logins`.

```bash
printf 'Jan  1 10:00:0%s host sshd[42]: Failed password for alice from 192.0.2.1 port 2222 ssh2\n' 1 2 >> "$lab/auth.log"
```

После получения события остановите запущенный процесс.

```bash
kill -TERM "$agent_pid"
wait "$agent_pid"
```

Проверка из корня проекта в Ubuntu без запуска детекторов:

```bash
python3 -c 'from hids.config import load_config, validate_config; print(validate_config(load_config("config/hids.toml")).logs)'
```

## Чтение новых строк журнала

`LogReader` работает с обычными текстовыми файлами Linux.
Для каждого файла создайте один экземпляр и повторно вызывайте
`read_new_lines()`. Первый успешный вызов пропускает историю, включая
незавершённую старую строку. Следующие вызовы возвращают строки без LF
или CRLF. Незавершённые байты остаются в памяти до появления LF.
Ошибочные последовательности UTF-8 заменяются символом `�`.

Пример в Ubuntu из корня проекта использует временный файл.

```bash
python3 - <<'PY'
from pathlib import Path
from tempfile import TemporaryDirectory
from hids.logs.reader import LogReader

with TemporaryDirectory() as tmp:
    path = Path(tmp) / "auth.log"
    path.write_bytes(b"old\n")
    reader = LogReader(path)
    print(reader.read_new_lines())
    with path.open("ab") as log:
        log.write(b"first\nsec")
    print(reader.read_new_lines())
    with path.open("ab") as log:
        log.write(b"ond\n")
    print(reader.read_new_lines())
    print(reader.read_new_lines())
PY
```

За вызов считывается до 256 КиБ. Строки длиннее 64 КиБ до LF пропускаются
с предупреждением. Ошибки открытия и чтения передаются через `OSError`.
Позиция хранится в памяти. При смене устройства или inode и при уменьшении
размера ниже текущей позиции чтение начинается с начала файла.
После ротации непрочитанный конец старого файла может потеряться. Если
файл обнулили и снова заполнили между проверками, считыватель может
пропустить начало новых данных. После перезапуска история пропускается.

## Разбор SSH-аутентификации

`parse_ssh_line(line)` принимает одну текстовую запись от `sshd[PID]` или
`sshd-session[PID]` с именем хоста и временем в формате классического syslog
или ISO 8601 с часовым поясом. Поддерживаются результаты `Failed` и `Accepted`
для `password` и `publickey`, имена пользователей без пробелов, IPv4 и IPv6.
Парсер проверяет IP-адрес, порт и время. Время сохраняется строкой, поскольку
в классическом syslog отсутствуют год и часовой пояс.

Функция возвращает неизменяемый `SSHAuthEvent` или `None` для неподдерживаемой
или некорректной записи. Внутри `Failed password for invalid user ...` признак
`invalid_user` равен `True`. Отдельные сообщения `Invalid user` и PAM могут
сопровождать ту же попытку входа, поэтому парсер их пропускает.
Одна запись описывает результат аутентификации.

Пример из корня проекта в Ubuntu использует синтетическую строку.

```bash
python3 - <<'PY'
from hids.logs.ssh import parse_ssh_line

line = "Dec 25 14:32:10 ubuntu sshd[2451]: Failed password for invalid user admin from 192.0.2.15 port 54321 ssh2"
print(parse_ssh_line(line))
PY
```

## Скользящее окно неудачных входов SSH

Используйте один экземпляр `SSHFailureDetector` на журнал между чтениями.
Метод `process()` принимает результат парсинга `SSHAuthEvent`. Он возвращает
`SecurityEvent` типа `ssh_failed_logins` уровня `HIGH` при достижении порога
или `None`. Отказы по паролю и ключу для разных пользователей с одного IP
суммируются. Успешный вход не добавляет попытку и не обнуляет счётчик.
Поле `username` относится к записи, вызвавшей срабатывание.

Окно заканчивается в самый поздний момент T среди обработанных записей.
Учитываются попытки строго после T − `window_seconds` и до T включительно.
Запоздавшие записи внутри окна учитываются, более старые пропускаются.
Для повторного оповещения по тому же IP число отказов должно сначала
опуститься ниже порога. Очередь очищается при поступлении записей.

Метки ISO учитывают смещение UTC. Для классического syslog выбирается
ближайшая к моменту обработки дата в часовом поясе Ubuntu. При чтении
архивов или неверных часах хоста привязка времени может быть неточной.

Пример с четырьмя синтетическими отказами и порогом 3 за 60 секунд:

```bash
python3 - <<'PY'
from pathlib import Path
from hids.config import LogsConfig
from hids.logs.detector import SSHFailureDetector
from hids.logs.ssh import parse_ssh_line

detector = SSHFailureDetector(LogsConfig(Path("/tmp/auth.log"), threshold=3))
for second in (0, 10, 20, 30):
    line = (f"2026-01-01T10:00:{second:02d}Z ubuntu sshd[42]: "
            "Failed password for alice from 192.0.2.1 port 2222 ssh2")
    alert = detector.process(parse_ssh_line(line))
    print(second, alert.event_type if alert else "-")
PY
```

## Сквозные тесты мониторинга SSH

Из корня проекта в Ubuntu запустите три сценария.

```bash
python3 -m unittest discover -s tests -p "test_ssh_e2e.py" -v
```

Тесты запускают `python3 -m hids` в отдельном процессе. Конфигурация,
синтетический журнал, эталон FIM и вывод JSON Lines находятся во временном
каталоге. SSH-сервер, сетевые подключения и права root не требуются.

- Несколько циклов чтения проверяют накопление отказов с одного IP,
  пропуск старых записей и отсутствие повторного оповещения.
- При ротации журнала детектор сохраняет счётчик и ждёт завершения строки
  в новом файле.
- При исчезновении журнала FIM продолжает работать. После восстановления
  журнала агент снова обнаруживает отказы SSH без перезапуска.

Тесты ожидают диагностическое сообщение `Конец цикла проверок` уровня DEBUG
в stderr, читают события из stdout и проверяют штатный выход по SIGINT
или SIGTERM. При изменении текста сообщения обновите и тест ожидания.

## Сборка библиотеки C в Ubuntu WSL2

Для сборки и полного набора тестов нужны GCC, GNU Make и заголовки
стандартной библиотеки C. Если их нет, установите в Ubuntu пакет
`build-essential`. Запускайте команды из корня проекта в WSL.

```bash
make native
make test-native
python3 -B -m unittest discover -s tests -v
```

`make` без аргументов также собирает библиотеку. Цепочка сборки выглядит так:

```text
native/hids.c + native/proc.c + native/tcp.c + native/hids.h
           │  gcc -std=c11 -Wall -Wextra -fPIC -c
           ▼
      build/hids.o + build/proc.o + build/tcp.o
           │  gcc -shared
           ▼
    build/libhids.so
```

Файл `native/hids.h` объявляет функции, доступные вызывающему коду.
`native/hids.c`, `native/proc.c` и `native/tcp.c` содержат их определения. Make заново компилирует объектный
файл при изменении исходника, заголовка или Makefile и затем обновляет
библиотеку. Для полной пересборки, например после смены флагов в командной
строке, выполните `make clean`, затем `make native`. Очистка удаляет только
`build/hids.o`, `build/proc.o`, `build/tcp.o` и `build/libhids.so`.

Проверка из Python загружает библиотеку по абсолютному пути. Нативный тест
сам вызывает `make native` и проверяет, что версия двоичного интерфейса
(ABI) равна 1. Сейчас агент работает без загрузки библиотеки при запуске.

```bash
python3 - <<'PY'
import ctypes
from pathlib import Path

lib = ctypes.CDLL(str(Path("build/libhids.so").resolve()))
lib.hids_abi_version.argtypes = []
lib.hids_abi_version.restype = ctypes.c_uint32
print(lib.hids_abi_version())
PY
```

Проверить формат ELF и экспортируемые функции можно командами
`readelf -h build/libhids.so` и `nm -D --defined-only build/libhids.so`.
Артефакты сборки в `build/` игнорируются Git.

## PID, PPID и UID через C

Библиотека выполняется в процессе, который её загрузил. В примере ниже
это Python. Функции объявлены в `native/hids.h` и определены в
`native/hids.c`. Все три вызываются без аргументов.

| Функция библиотеки | Что возвращает Linux | Тип C в интерфейсе | Тип ctypes |
| --- | --- | --- | --- |
| `hids_getpid()` | PID текущего процесса | `int32_t` | `c_int32` |
| `hids_getppid()` | PID родительского процесса | `int32_t` | `c_int32` |
| `hids_getuid()` | Реальный UID процесса | `uint32_t` | `c_uint32` |

Соберите библиотеку в Ubuntu и сравните значения в одном процессе.

```bash
make native
python3 - <<'PY'
import ctypes
import os
from pathlib import Path

lib = ctypes.CDLL(str(Path("build/libhids.so").resolve()))
for name, function, python_call, result_type in [
    ("PID", lib.hids_getpid, os.getpid, ctypes.c_int32),
    ("PPID", lib.hids_getppid, os.getppid, ctypes.c_int32),
    ("UID", lib.hids_getuid, os.getuid, ctypes.c_uint32),
]:
    function.argtypes = []
    function.restype = result_type
    print(name, "C =", function(), "Python =", python_call())
PY
```

Для дополнительной проверки прочитайте `/proc/self/status` из того же
процесса Python. Сравните поля `Pid`, `PPid` и первое число строки `Uid`.
У отдельного процесса `cat /proc/self/status` будет собственный PID.
В WSL эти идентификаторы относятся к Linux. Значения PID могут меняться
при каждом запуске. Реальный UID может отличаться от эффективного UID,
который возвращает `geteuid()`.

## Передача структуры из C в Python

`get_current_process()` из `hids.native` возвращает новый объект `ProcessInfo`.
Библиотека загружается при первом вызове. После обновления исходников
выполните `make native` и перезапустите Python, чтобы загрузить новую сборку.

```bash
make native
python3 - <<'PY'
import ctypes
import os
from hids.native import ProcessInfo, get_current_process

info = get_current_process()
print("PID, PPID, UID:", info.pid, info.ppid, info.uid)
print("Size:", ctypes.sizeof(info), "Alignment:", ctypes.alignment(info))
print("Address:", hex(ctypes.addressof(info)))
print("Bytes:", bytes(info).hex(" "))
for name, field_type in ProcessInfo._fields_:
    offset = getattr(ProcessInfo, name).offset
    print(name, "offset =", offset, "size =", ctypes.sizeof(field_type))
assert (info.pid, info.ppid, info.uid) == (os.getpid(), os.getppid(), os.getuid())
PY
```

Функция C `int hids_get_current_process(HidsProcessInfo *out)` получает
адрес буфера, выделенного вызывающей стороной. Python создаёт `ProcessInfo()`
и передаёт адрес через `ctypes.byref(info)`. C записывает поля через
`out->pid`, `out->ppid` и `out->uid`, не сохраняет указатель и не вызывает
`free()`. После возврата объектом продолжает владеть Python.

| Поле | Тип в C | Тип в Python | Смещение в байтах |
| --- | --- | --- | ---: |
| pid | int32_t | ctypes.c_int32 | 0 |
| ppid | int32_t | ctypes.c_int32 | 4 |
| uid | uint32_t | ctypes.c_uint32 | 8 |

Размер структуры 12 байт, выравнивание 4 байта. Сборка проверяет эти
условия через `_Static_assert`, а `make test-native` проверяет их в Python.
Функция возвращает 0 при успехе и код `EINVAL` при `NULL`. Ненулевой адрес
должен указывать на доступную для записи структуру нужного размера.
Обёртка преобразует ненулевой код возврата в `OSError`.

## Сведения об одном процессе из procfs

В Ubuntu WSL2 выполните команды из корня проекта.

```bash
make native
python3 -B - <<'PY'
import os
from hids.native import read_process_status

info = read_process_status(os.getpid())
print(info.pid, info.ppid, info.uid)
print("Name:", info.name.decode("utf-8", errors="replace"))
print("State:", info.state.decode("ascii"))
PY
make test-native
```

`read_process_status(pid)` принимает положительный целочисленный PID Linux
в диапазоне `int32_t`. Функция C `hids_read_process_status` читает
`/proc/<pid>/status`. Она извлекает `Name`, первую букву `State`, `Pid`,
`PPid` и первое число `Uid` (реальный UID). Имя из procfs может быть сокращено
ядром и не является полным путём к исполняемому файлу.

Результат — отдельная структура `ProcessStatus` размером 80 байт.
В ней три числа, массив `char name[64]`, один символ `state` и три байта
выравнивания. В Python имя и состояние доступны как `bytes`. Буфер строки
`getline` освобождается в C после копирования данных. Структурой владеет Python.

При ошибке функция C возвращает код ошибки, не меняя выходной буфер.
Python отклоняет неверный PID через `ValueError`, а системные ошибки
передаёт как `OSError`. Например, процесс может завершиться до открытия
файла (`FileNotFoundError`), а доступ к файлу состояния может быть ограничен
(`PermissionError`). PID может использоваться повторно. Данные отражают
состояние на момент чтения.

## Перечисление процессов Linux

Функция `list_pids()` возвращает отсортированный список положительных PID,
видимых в текущем пространстве процессов через `/proc`. В WSL это процессы
Linux. Для проверки из корня проекта выполните команды в Ubuntu.

```bash
make native
python3 -B - <<'PY'
import os
from hids.native import list_pids, read_process_status

pids = list_pids()
print("Количество PID:", len(pids))
print("Текущий процесс в списке:", os.getpid() in pids)
for pid in pids[:10]:
    try:
        info = read_process_status(pid)
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        continue
    print(pid, info.name.decode(errors="replace"))
PY
```

`hids_list_pids(pids, capacity, count)` открывает каталог `/proc` и выбирает
имена, состоящие только из цифр. Массив принадлежит вызывающей стороне.
`capacity` задаёт число элементов `int32_t`, а `*count` получает общее число
найденных PID. Если массив слишком мал, функция возвращает `ENOSPC`.
Это также относится к вызову с `NULL` и нулевой вместимостью при непустом
списке. Python увеличивает буфер и повторяет обход. При других ошибках
обёртка выдаёт `OSError`.

Список не является атомарным снимком. Во время обхода процессы могут
запускаться и завершаться. При последующем чтении статуса PID уже может
принадлежать другому процессу. Runner пока не вызывает `list_pids()`.

## Массив сведений о процессах

`list_processes()` за один обход `/proc` собирает доступные статусы и возвращает
список структур `ProcessStatus`, отсортированный по PID. Для проверки в WSL
выполните из корня проекта

```bash
make native
python3 -B - <<'PY'
import os
from hids.native import list_processes

processes = list_processes()
current = next(p for p in processes if p.pid == os.getpid())
print(len(processes), current.pid, current.name.decode(errors="replace"))
PY
```

Функция C `hids_list_processes(&items, &count)` выделяет память для восьми
структур при первой успешной записи и удваивает вместимость через `realloc()`.
Читать можно только первые `count` элементов. При пустом результате указатель
равен `NULL`, количество равно нулю. При ошибке C освобождает выделенный блок.
При успехе Python копирует структуры через `from_buffer_copy()` и в блоке
`finally` передаёт исходный адрес в `hids_free_processes()`. Поля имени и
состояния находятся внутри структуры, поэтому копии самостоятельны.

Если при чтении статуса процесс исчез или доступ запрещён, функция пропускает
его. Другие ошибки прерывают сбор и приводят к `OSError`. Отсутствие PID в
результате само по себе не доказывает завершение процесса.

## Настройки мониторинга процессов

Секция `[processes]` необязательна. Без неё `config.processes` равен `None`.
При наличии секции Runner вызывает `ProcessMonitor.check()` каждый цикл.
Перед запуском соберите библиотеку командой `make native`. Если обе секции
`[processes]` и `[ports]` отсутствуют, агент работает без `libhids.so`.

```toml
[processes]
watch_names = ["sleep", "hids-demo"]
```

Укажите в `watch_names` непустой массив уникальных имён из поля `Name`
в `/proc/<PID>/status`. Имена задаются буквально с учётом регистра и пробелов.
Например, для команды `/bin/sleep 30` укажите `sleep`. Шаблоны не раскрываются.
Пустые строки, строки только из пробелов, непечатные символы и `/` запрещены.
Предел в 63 байта UTF-8 задан размером поля `HidsProcessStatus.name` с учётом
завершающего нуля. Linux может показывать сокращённое имя. Проверить имя
текущей оболочки и настройки можно из корня проекта в Ubuntu.

```bash
grep '^Name:' "/proc/$$/status"
python3 -B - <<'PY'
from hids.config import load_config, validate_config

config = validate_config(load_config("config/hids.toml"))
print(config.processes)
PY
```

Для проверки только процессов в Ubuntu выполните в одном терминале

```bash
make native
lab=$(mktemp -d)
printf '[agent]\ninterval_seconds = 1\n[processes]\nwatch_names = ["sleep"]\n' > "$lab/hids.toml"
sleep 10 &
echo "PID: $!"
python3 -B -m hids --config "$lab/hids.toml" --once
```

Ожидается событие `watched_process_detected` для `sleep` с указанным PID. Каждый запуск
`--once` начинает с пустой истории. В непрерывном режиме один экземпляр
детектора сохраняет историю до завершения агента. При ошибке сбора Runner
пишет сообщение в stderr, сохраняет историю и повторяет проверку в следующем
цикле. В режиме `--once` ошибка проверки даёт код выхода 1.

## Детектор наблюдаемых процессов

Передавайте полные снимки от `list_processes()` одному экземпляру
`ProcessDetector`. При первом вызове каждое совпадение даёт событие
`watched_process_detected` уровня `INFO`. Затем детектор сообщает только о
парах (PID, имя), которых не было в предыдущем снимке. Изменение состояния
процесса повторного события не вызывает. Пример для Ubuntu после `make native`

```bash
python3 -B - <<'PY'
import json
from subprocess import Popen
from hids.config import ProcessesConfig
from hids.native import list_processes
from hids.processes.detector import ProcessDetector

detector = ProcessDetector(ProcessesConfig(("sleep",)))
detector.process(list_processes())
with Popen(["sleep", "30"]) as child:
    try:
        def check():
            return [e for e in detector.process(list_processes())
                    if e.details["pid"] == child.pid]

        event, = check()
        print(json.dumps(event.to_dict(), ensure_ascii=False))
        assert check() == []
        print("OK")
    finally:
        child.terminate()
PY
```

Пример выводит событие для дочернего процесса и проверяет отсутствие повтора.
При ошибке сбора пропустите вызов детектора. Пустой снимок сбрасывает
историю совпадений. После пропуска отдельного процесса из-за ограничений
доступа возможен повтор события. Если между обходами PID получил другой
процесс с тем же именем, детектор не различит их.

## Чтение TCP/IPv4 в C

`hids_list_tcp4_sockets(items, capacity, &count)` читает `/proc/net/tcp`
в сетевом пространстве имён вызывающего процесса. В WSL2 это таблица
Linux. В неё входят слушающие сокеты и соединения в разных состояниях.
IPv6 и UDP сюда не входят.

Массив `HidsTcp4Socket` принадлежит вызывающей стороне. Вместимость задаётся
в элементах. При нехватке места функция возвращает `ENOSPC` и сообщает
полное число записей в `count`. Для подсчёта можно передать `NULL, 0`.
Между обходами число сокетов может измениться. При другой ошибке отбросьте
результат целиком.

`hids_parse_tcp4_line` проверяет номер строки и разбирает локальный адрес,
удалённый адрес, порты и состояние. Например, на little-endian машине строка
`0: 0100007F:1F90 00000000:0000 0A` описывает слушающий сокет
`127.0.0.1:8080`. Запись числа `0x0100007F` в память даёт байты
`7F 00 00 01`, которые читает `inet_ntop`. Порт уже напечатан как число,
поэтому достаточно перевести `1F90` из шестнадцатеричной системы в десятичную.

Проверка с временным локальным соединением в Ubuntu

```bash
make native
python3 -B -m unittest discover -s tests -p 'test_native_tcp.py' -v
```

Формат описан в [документации ядра Linux](https://docs.kernel.org/networking/proc_net_tcp.html).
Ядро рекомендует `tcp_diag` для новых реализаций. В учебном модуле используем
procfs для практики разбора текстовых полей и работы с порядком байтов.

## TCP/IPv4 через Python и ctypes

`list_tcp4_sockets()` возвращает список структур `Tcp4Socket` в порядке
чтения `/proc/net/tcp`. Адреса хранятся как ASCII-байты, порты и состояние
доступны как целые числа. Повторно менять порядок байтов не требуется.
Пример создаёт временный сокет на локальном интерфейсе Ubuntu и выводит
его данные после закрытия сокета.

```bash
make native
python3 -B - <<'PY'
import socket
from hids.native import list_tcp4_sockets

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.bind(("127.0.0.1", 0))
    server.listen()
    port = server.getsockname()[1]
    snapshot = list_tcp4_sockets()

for row in snapshot:
    if row.local_address == b"127.0.0.1" and row.local_port == port:
        print(row.local_address.decode("ascii"), row.local_port, f"{row.state:02X}")
PY
```

Для слушающего сокета ожидается состояние `0A`. Python выделяет буфер на
256 записей. При `ENOSPC` обёртка увеличивает его и повторяет обход целиком.
Возвращённые структуры удерживают массив в памяти. Ручной вызов `free()`
не требуется. Ошибка загрузки библиотеки вызывает `NativeLibraryError`,
ошибка чтения таблицы вызывает `OSError` с путём `/proc/net/tcp`.

## Слушающие TCP/IPv4-сокеты

`extract_tcp4_listeners(snapshot)` выбирает записи с состоянием `LISTEN`
(`0x0A`) и возвращает `frozenset[Tcp4Listener]`. Каждая пара из локального
IPv4-адреса и порта встречается один раз. Установленные соединения на этом же
порту не учитываются. Результат независим от исходного буфера `ctypes`.

Для проверки в WSL из корня проекта выполните

```bash
make native
python3 -B - <<'PY'
import socket
from hids.native import list_tcp4_sockets
from hids.ports.listeners import extract_tcp4_listeners

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.bind(("127.0.0.1", 0))
    server.listen()
    print("Тестовый порт", server.getsockname()[1])
    listeners = extract_tcp4_listeners(list_tcp4_sockets())
    for item in sorted(listeners):
        print(f"{item.address}:{item.port}")
PY
```

`127.0.0.1` означает привязку к локальному интерфейсу обратной петли.
`0.0.0.0` означает привязку ко всем локальным IPv4-адресам в текущем сетевом
пространстве имён. По одной привязке нельзя установить доступность порта
из внешней сети. В WSL2 на неё также влияют сетевой режим и правила
брандмауэра.

## Настройки мониторинга портов

Секция `[ports]` задаёт ожидаемые привязки TCP/IPv4 для `PortDetector`.
При наличии секции Runner каждый цикл вызывает `PortMonitor.check()`.
Монитор читает `/proc/net/tcp`, выделяет слушающие сокеты и передаёт их
одному экземпляру детектора. Правила HIDS не меняют настройки брандмауэра.

```toml
[ports]
allowed_listeners = ["127.0.0.1:8080", "192.0.2.1:443"]
```

Без секции `config.ports` равен `None`. Если секция есть, укажите массив
`allowed_listeners`. В примере репозитория он пуст (`[]`), поэтому исключений нет.
Каждая строка задаёт точный IPv4-адрес и десятичный порт от 1 до 65535
(от одной до пяти цифр). Имена хостов, IPv6 и повторные привязки отклоняются.
`0.0.0.0:8080` соответствует только записи с адресом `0.0.0.0`.
Для `127.0.0.1:8080` требуется отдельное правило.

Проверить настройки из корня проекта можно без сборки нативной библиотеки.

```bash
python3 -B - <<'PY'
from hids.config import load_config, validate_config

config = validate_config(load_config("config/hids.toml"))
print(config.ports)
PY
```

## Запуск мониторинга портов в WSL2

Из корня проекта запустите отдельную проверку без FIM, SSH и процессов.

```bash
make native
lab=$(mktemp -d)
printf '[agent]\ninterval_seconds = 2\n[ports]\nallowed_listeners = []\n' > "$lab/hids.toml"
python3 -B -m hids --config "$lab/hids.toml"
```

Во втором терминале той же Ubuntu создайте временный слушающий сокет.

```bash
python3 - <<'PY'
import socket
import time

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.bind(("127.0.0.1", 0))
    server.listen()
    print("Тестовая привязка", server.getsockname(), flush=True)
    time.sleep(10)
PY
```

Проверьте, что агент вывел ровно одно событие с тестовым адресом и портом.
При запуске возможны события для уже работающих служб. Остановите агент
через Ctrl+C. Каждый отдельный запуск с `--once` начинает с пустой истории.
Если чтение таблицы завершилось ошибкой, агент сохраняет предыдущий снимок
и пишет диагностику в stderr. В непрерывном режиме он повторяет проверку
в следующем цикле, а с `--once` завершается с кодом 1.

## Детектор неожиданных слушающих TCP-портов

Передавайте полные снимки от `extract_tcp4_listeners()` одному экземпляру
`PortDetector`. При первом вызове каждая привязка вне `allowed_listeners`
даёт событие `unexpected_tcp_listener` уровня `MEDIUM`. В следующих снимках
событие появляется только для новых пар адреса и порта. Закрытие порта
проходит без события. Если после закрытия привязка появляется снова,
детектор сообщит о ней повторно. История хранится в памяти экземпляра.

При ошибке сбора пропускайте вызов `process()`. Успешный пустой снимок
очищает историю. Изменения между двумя обходами могут остаться незамеченными.

Проверка из корня проекта в Ubuntu после `make native`. Пример использует
пустой список исключений и проверяет только события временного сокета.

```bash
python3 -B - <<'PY'
import json
import socket
from hids.config import PortsConfig
from hids.native import list_tcp4_sockets
from hids.ports.detector import PortDetector
from hids.ports.listeners import extract_tcp4_listeners

detector = PortDetector(PortsConfig())

def scan():
    return detector.process(extract_tcp4_listeners(list_tcp4_sockets()))

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.bind(("127.0.0.1", 0))
    address, port = server.getsockname()
    scan()
    server.listen()

    def matches(event):
        return event.details == {"local_address": address, "local_port": port}

    event, = filter(matches, scan())
    print(json.dumps(event.to_dict(), ensure_ascii=False))
    assert not any(map(matches, scan()))
    print("OK")
PY
```

Сокет переходит в состояние `LISTEN` после первого снимка. Ожидается одна
строка JSON и `OK` после проверки следующего снимка.

## Архитектура

Python управляет запуском агента, читает конфигурацию, проверяет
целостность файлов и выводит события в JSON Lines. Runner последовательно
вызывает включённые проверки FIM, SSH, процессов и портов.
Модуль на C читает из `/proc` сведения о процессах и таблицу TCP/IPv4.
Python загружает
`libhids.so` через `ctypes` при обращении к нативной обёртке.

## Структура

| Каталог | Назначение |
| --- | --- |
| `hids/` | Пакет Python и обёртки для библиотек C |
| `native/` | Исходники и заголовочные файлы C |
| `build/` | Локальные объектные файлы и библиотеки Linux |
| `config/` | Примеры конфигурации |
| `tests/` | Автоматические тесты |
| `scripts/` | Локальные сценарии демонстрации |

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
