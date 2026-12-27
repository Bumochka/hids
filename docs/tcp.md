# Мониторинг TCP/IPv4

[К обзору проекта](../README.md) · Команды выполняются из корня проекта в Bash под Ubuntu.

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
