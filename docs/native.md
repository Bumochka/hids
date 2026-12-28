# Библиотека C и мониторинг процессов

[К обзору проекта](../README.md) · Команды выполняются из корня проекта в Bash под Ubuntu.

## Сборка библиотеки C в Ubuntu WSL2

Для сборки и полного набора тестов нужны GCC, GNU Make и заголовки
стандартной библиотеки C. Если их нет, установите в Ubuntu пакет
`build-essential`. Запускайте команды из корня проекта в WSL.

```bash
make native
make test-native
python3 -B -m unittest discover -s tests -v
```

`make` без аргументов также собирает библиотеку. Сборка проходит в два шага.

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

## Динамический анализ памяти

В Ubuntu для этой проверки нужны Valgrind и GCC с поддержкой AddressSanitizer
и UndefinedBehaviorSanitizer. Из корня проекта выполните

```bash
make test-memory
```

Тест `tests/native_memory.c` вызывает функции C напрямую. Он десять раз
перечисляет процессы и читает таблицу TCP, проверяет строки и ограничивает
вместимость буферов PID и TCP одним элементом. При большем числе записей
библиотека должна вернуть `ENOSPC` и полный размер выборки.

1. Valgrind Memcheck запускает `build/native-memory` с обычной `libhids.so`.
   Ожидаются `0 bytes in 0 blocks` при выходе и `ERROR SUMMARY: 0 errors`.
2. GCC собирает исходники библиотеки вместе с тестом в отдельный файл
   `build/native-sanitized`. ASan проверяет обращения к памяти, UBSan выявляет
   ряд случаев неопределённого поведения. Успешный запуск завершается строкой
   `10 scans OK` с максимальным числом процессов и кодом выхода 0.

Массив процессов выделяет библиотека. При первом выделении он рассчитан
на восемь структур. Если максимальный снимок содержит больше восьми записей,
выполняется и ветка расширения через `realloc()`. После обработки каждого
снимка тест вызывает `hids_free_processes()` ровно один раз для полученного
указателя. Число процессов зависит от нагрузки в WSL2.

Динамический анализ охватывает выполненные ветки C. Он не проверяет работу
Python с указателями через `ctypes` и не моделирует отказ выделения памяти.
Для проверки интерфейса Python отдельно выполните `make test-native`.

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
принадлежать другому процессу. Для мониторинга агент получает сразу массив сведений о процессах.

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
