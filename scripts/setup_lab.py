"""Create a fresh demonstration workspace for the four HIDS monitors."""

import argparse
import json
import shutil
import sys
from pathlib import Path
from tempfile import mkdtemp

from hids.config import ConfigError, load_config, validate_config
from hids.fim.monitor import initialize_baseline
from hids.fim.storage import BaselineError
from hids.native import NativeLibraryError, list_tcp4_sockets
from hids.ports.listeners import extract_tcp4_listeners


FIM_ORIGINALS = {"settings.conf": b"debug=false\n", "users.txt": b"alice\nbob\n"}


def create_lab(parent: Path = Path("/tmp")) -> Path:
    """Keep the lab after success. Remove only this new directory on setup failure."""
    listeners = extract_tcp4_listeners(list_tcp4_sockets())
    allowed = [f"{item.address}:{item.port}" for item in sorted(listeners)]
    root = Path(mkdtemp(prefix="hids-", dir=parent))
    try:
        watched = root / "watched"
        watched.mkdir()
        for name, data in FIM_ORIGINALS.items():
            (watched / name).write_bytes(data)
        auth_log = root / "auth.log"
        auth_log.touch(mode=0o600)

        # JSON strings and arrays of ASCII endpoints are also valid TOML here.
        config_path = root / "hids.toml"
        config_path.write_text(f"""\
[agent]
interval_seconds = 2
log_level = "INFO"

[fim]
directories = [{json.dumps(str(watched), ensure_ascii=False)}]
recursive = false

[logs]
auth_log = {json.dumps(str(auth_log), ensure_ascii=False)}
threshold = 3
window_seconds = 60

[processes]
watch_names = ["{root.name}"]

[ports]
allowed_listeners = {json.dumps(allowed)}

[alerts]
file = {json.dumps(str(root / "alerts.jsonl"), ensure_ascii=False)}
min_severity = "INFO"
dedup_seconds = 60
""", encoding="utf-8")
        config = validate_config(load_config(config_path))
        if config.fim is None:
            raise ConfigError("В лабораторной конфигурации отсутствует секция [fim]")
        initialize_baseline(config.fim, root / "baseline.json")
    except BaseException:
        shutil.rmtree(root)
        raise
    return root


def main() -> int:
    parser = argparse.ArgumentParser(description="Создать лабораторию HIDS в /tmp")
    parser.parse_args()
    try:
        root = create_lab()
    except NativeLibraryError as exc:
        print(f"{exc}. Выполните make native и повторите запуск", file=sys.stderr)
        return 1
    except (OSError, ConfigError, BaselineError) as exc:
        print(f"Не удалось создать лабораторию HIDS: {exc}", file=sys.stderr)
        return 1
    print(root)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
