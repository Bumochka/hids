"""Run a short-lived, lab-named child for the HIDS process monitor."""

import argparse
import os
import signal
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from hids.config import ConfigError
from scripts.setup_lab import load_lab


@contextmanager
def simulate_process(root: Path, duration: int = 10) -> Iterator[subprocess.Popen]:
    """Keep the test child available to the caller, reaping it even on early exit."""
    config = load_lab(root)
    if config.processes is None or config.processes.watch_names != (root.name,):
        raise ValueError("Ожидалось имя лаборатории в processes.watch_names")
    if len(root.name.encode("utf-8")) > 15:
        raise ValueError("Имя процесса лаборатории превышает 15 байт")
    if type(duration) is not int or not 1 <= duration <= 300:
        raise ValueError("Длительность должна быть целым числом от 1 до 300 секунд")

    with TemporaryDirectory(dir=root) as staging:
        command = Path(staging) / root.name
        command.symlink_to(sys.executable)
        # Linux derives comm from the executable name. Only run our fixed sleep code.
        args = [command, "-I", "-S", "-B", "-c",
                "import sys, time; time.sleep(int(sys.argv[1]))", str(duration)]
        with subprocess.Popen(args, stdin=subprocess.DEVNULL) as child:
            try:
                name = Path(f"/proc/{child.pid}/comm").read_bytes().removesuffix(b"\n")
                if name != root.name.encode("utf-8") or child.poll() is not None:
                    raise RuntimeError("Не удалось подтвердить имя запущенного процесса")
                yield child
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()


def main() -> int:
    parser = argparse.ArgumentParser(description="Запустить тестовый процесс лаборатории HIDS")
    parser.add_argument("--lab", type=Path, default=os.environ.get("HIDS_LAB"),
                        help="Каталог scripts.setup_lab (по умолчанию HIDS_LAB)")
    parser.add_argument("--duration", type=int, default=10, help="Длительность в секундах (1–300)")
    args = parser.parse_args()
    if args.lab is None:
        parser.error("Укажите --lab или задайте HIDS_LAB через scripts.setup_lab")

    def stop(signum, frame):
        raise SystemExit(128 + signum)

    previous = signal.signal(signal.SIGTERM, stop)
    try:
        with simulate_process(args.lab, args.duration) as child:
            print(f"Имя={args.lab.name} PID={child.pid} PPID={os.getpid()} "
                  f"длительность={args.duration} с", flush=True)
            if child.wait() != 0:
                raise RuntimeError(f"Дочерний процесс завершился с кодом {child.returncode}")
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, ConfigError, RuntimeError) as exc:
        print(f"Ошибка симуляции процесса: {exc}", file=sys.stderr)
        return 1
    finally:
        signal.signal(signal.SIGTERM, previous)
    print("Тестовый процесс завершён")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
