# Контроль целостности файлов

[К обзору проекта](../README.md) · Команды выполняются из корня проекта в Bash под Ubuntu.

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
