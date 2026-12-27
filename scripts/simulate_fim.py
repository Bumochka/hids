"""Trigger the three FIM changes in a fresh scripts.setup_lab workspace."""

import argparse
import os
import stat
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from hids.config import ConfigError
from scripts.setup_lab import FIM_ORIGINALS, load_lab


def simulate_fim(root: Path) -> None:
    """Validate all inputs before changing only the three fixed lab names."""
    load_lab(root)
    directory = os.open(root / "watched", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if set(os.listdir(directory)) != set(FIM_ORIGINALS):
            raise ValueError("Состав watched изменён. Создайте новую лабораторию")
        for name, data in FIM_ORIGINALS.items():
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError(f"{name} должен быть обычным файлом без дополнительных ссылок")
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            with os.fdopen(fd, "rb") as stream:
                if stream.read(len(data) + 1) != data:
                    raise ValueError(f"{name} уже изменён. Создайте новую лабораторию")

        # Stage outside watched so a concurrent scan cannot see temporary files.
        with TemporaryDirectory(dir=root) as staging:
            settings = Path(staging) / "settings.conf"
            settings.write_bytes(b"debug=true\n")
            extra = Path(staging) / "unknown.txt"
            extra.write_bytes(b"unexpected content\n")
            os.link(extra, "unknown.txt", dst_dir_fd=directory)
            os.replace(settings, "settings.conf", dst_dir_fd=directory)
            os.unlink("users.txt", dir_fd=directory)
    finally:
        os.close(directory)


def main() -> int:
    parser = argparse.ArgumentParser(description="Симуляция изменений FIM в лаборатории HIDS")
    parser.add_argument("--lab", type=Path, default=os.environ.get("HIDS_LAB"),
                        help="Каталог scripts.setup_lab (по умолчанию HIDS_LAB)")
    args = parser.parse_args()
    if args.lab is None:
        parser.error("Укажите --lab или задайте HIDS_LAB через scripts.setup_lab")
    try:
        simulate_fim(args.lab)
    except (OSError, ValueError, ConfigError, RuntimeError) as exc:
        print(f"Ошибка симуляции FIM: {exc}", file=sys.stderr)
        return 1
    print("Изменён settings.conf, создан unknown.txt, удалён users.txt")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
