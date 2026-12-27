"""Append synthetic OpenSSH failures to a private demonstration log."""

import argparse
import os
import stat
import sys
from datetime import UTC, datetime
from pathlib import Path

from hids.config import ConfigError
from hids.logs.reader import READ_SIZE
from scripts.setup_lab import load_lab


def simulate_ssh(root: Path) -> int:
    """Generate one threshold's worth of failures without any network activity."""
    logs = load_lab(root).logs
    if logs is None or logs.auth_log != root / "auth.log":
        raise ValueError("Ожидался лабораторный журнал auth.log в секции [logs]")

    # Keep the entire demonstration burst within a single LogReader poll.
    stamp = datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    records = bytearray()
    for index in range(logs.threshold):
        line = (
            f"{stamp} hids-lab sshd[{2400 + index}]: Failed password "
            f"for alice from 192.0.2.15 port {50000 + index} ssh2\n"
        )
        records.extend(line.encode("ascii"))
        if len(records) > READ_SIZE:
            raise ValueError("Серия отказов превышает размер одного чтения журнала")

    flags = os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    fd = os.open(logs.auth_log, flags)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError("Ожидался обычный личный файл auth.log с правами 0600 без ссылок")
        if info.st_size and os.pread(fd, 1, info.st_size - 1) != b"\n":
            raise ValueError("Последняя строка auth.log не завершена")

        with os.fdopen(fd, "ab", closefd=False) as stream:
            stream.write(records)
    finally:
        os.close(fd)
    return logs.threshold


def main() -> int:
    parser = argparse.ArgumentParser(description="Синтетические отказы SSH в лаборатории HIDS")
    parser.add_argument("--lab", type=Path, default=os.environ.get("HIDS_LAB"),
                        help="Каталог scripts.setup_lab (по умолчанию HIDS_LAB)")
    args = parser.parse_args()
    if args.lab is None:
        parser.error("Укажите --lab или задайте HIDS_LAB через scripts.setup_lab")
    try:
        count = simulate_ssh(args.lab)
    except (OSError, ValueError, ConfigError, RuntimeError) as exc:
        print(f"Ошибка симуляции SSH: {exc}", file=sys.stderr)
        return 1
    print(f"В лабораторный auth.log добавлено записей Failed password: {count} (192.0.2.15)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
