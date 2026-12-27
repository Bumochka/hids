"""Exercise the CLI in Ubuntu with synthetic logs and no SSH server."""

import json
import select
import signal
import socket
import subprocess
import sys
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory


PROJECT = Path(__file__).resolve().parents[1]


def failure(second: int, ip: str = "192.0.2.15") -> str:
    return (
        f"2026-01-01T10:00:{second:02d}Z ubuntu sshd[2451]: "
        f"Failed password for alice from {ip} port 2222 ssh2\n"
    )


class SSHAgentTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.log = self.root / "auth.log"
        self.log.touch()
        self.output = self.root / "events.jsonl"
        self.target = self.root / "settings.conf"
        self.baseline = self.root / "baseline.json"

    def start_agent(self, *, fim=False, process_name=None, ports=False):
        config = self.root / "hids.toml"
        settings = (
            '[agent]\ninterval_seconds = 1\nlog_level = "DEBUG"\n'
            f'[logs]\nauth_log = "{self.log}"\nthreshold = 3\nwindow_seconds = 60\n'
        )
        command = [sys.executable, "-B", "-m", "hids", "--config", str(config)]
        if process_name or ports:
            subprocess.run(["make", "native"], cwd=PROJECT, check=True, timeout=30)
        if ports:
            settings += '[ports]\nallowed_listeners = []\n'
            settings += f'[alerts]\nfile = "{self.root}/alerts.jsonl"\ndedup_seconds = 60\n'
        if process_name:
            settings += f'[processes]\nwatch_names = ["{process_name}"]\n'
        if fim:
            self.target.write_bytes(b"original")
            settings += f'[fim]\nfiles = ["{self.target}"]\n'
            command.extend(["--baseline", str(self.baseline)])
        config.write_text(settings, encoding="utf-8")
        if fim:
            subprocess.run(command + ["--init-baseline"], cwd=PROJECT, capture_output=True,
                           check=True, timeout=5)

        with self.output.open("wb") as output:
            self.agent = self.enterContext(subprocess.Popen(
                command, cwd=PROJECT, stdout=output, stderr=subprocess.PIPE, bufsize=0
            ))
        self.addCleanup(self.kill_if_running)
        self.assertIn("Начато наблюдение", self.wait_cycle())
        # Existing listeners in the host namespace may produce first-scan events.
        self.assertEqual([e for e in self.events() if not ports or e["source"] != "ports"], [])

    def kill_if_running(self):
        if self.agent.poll() is None:
            self.agent.kill()

    def wait_cycle(self):
        # stderr is unbuffered so select sees each pending line in the pipe.
        deadline = time.monotonic() + 5
        lines = []
        while True:
            remaining = max(0, deadline - time.monotonic())
            if not select.select([self.agent.stderr], [], [], remaining)[0]:
                self.fail(f"Тайм-аут цикла: {lines}")
            line = self.agent.stderr.readline().decode("utf-8")
            self.assertTrue(line, lines)
            self.assertNotIn("Traceback", line)
            lines.append(line)
            if "Конец цикла проверок" in line:
                return "".join(lines)

    def stop_agent(self, sig):
        self.agent.send_signal(sig)
        _, stderr = self.agent.communicate(timeout=5)
        self.assertEqual(self.agent.returncode, 0, stderr)
        self.assertIn(sig.name.encode(), stderr)
        self.assertNotIn(b"Traceback", stderr)

    def events(self):
        return [json.loads(line) for line in self.output.read_text(encoding="utf-8").splitlines()]

    def append(self, text):
        with self.log.open("a", encoding="utf-8") as stream:
            stream.write(text)

    def test_all_monitors_across_cycles(self):
        command = self.root / self.root.name
        command.symlink_to(sys.executable)
        server = self.enterContext(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        server.bind(("127.0.0.1", 0))
        address, port = server.getsockname()
        self.start_agent(fim=True, process_name=command.name, ports=True)
        server.listen()
        with subprocess.Popen([command, "-I", "-S", "-c", "import time; time.sleep(30)"]) as child:
            try:
                self.target.write_bytes(b"changed")
                self.append(failure(1) + failure(2) + failure(3))
                self.wait_cycle()
                self.target.write_bytes(b"original")
                self.wait_cycle()
                self.stop_agent(signal.SIGTERM)
                self.assertIsNone(child.poll(), "Тестовый процесс завершился раньше времени")
                lines = (self.root / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
                self.assertEqual([json.loads(line) for line in lines], self.events())
                events = [e for e in self.events() if e["source"] != "ports" or
                          e["details"] == {"local_address": address, "local_port": port}]
                self.assertCountEqual([e["source"] for e in events],
                                      ["fim", "logs", "processes", "ports"])
                process = next(e for e in events if e["source"] == "processes")
                self.assertEqual(process["details"]["pid"], child.pid)
            finally:
                child.terminate()

    def test_threshold_across_cycles_and_no_replay(self):
        self.append(failure(0) * 3)
        self.start_agent()
        self.append(failure(1) + "unrelated\n" + failure(2) + failure(3, "192.0.2.20"))
        self.wait_cycle()
        self.assertEqual(self.events(), [])
        self.append(failure(4).replace("Failed", "Accepted") + failure(5) + failure(6))
        self.wait_cycle()
        self.wait_cycle()
        self.stop_agent(signal.SIGINT)
        alert, = self.events()
        self.assertEqual(alert["source"], "logs")
        self.assertEqual(alert["event_type"], "ssh_failed_logins")
        self.assertEqual(alert["severity"], "HIGH")
        self.assertEqual(alert["details"]["source_ip"], "192.0.2.15")
        self.assertEqual(alert["details"]["attempts"], 3)
        self.assertEqual(alert["details"]["log_timestamp"], "2026-01-01T10:00:05Z")

    def test_rotation_and_partial_record(self):
        self.start_agent()
        self.append(failure(1) + failure(2))
        self.wait_cycle()
        self.log.rename(self.root / "auth.log.1")
        self.append(failure(3).rstrip("\n"))
        self.wait_cycle()
        self.assertEqual(self.events(), [])
        self.append("\n")
        self.wait_cycle()
        self.stop_agent(signal.SIGTERM)
        self.assertEqual([e["event_type"] for e in self.events()], ["ssh_failed_logins"])

    def test_fim_continues_during_log_failure_and_ssh_recovers(self):
        self.start_agent(fim=True)
        saved = self.baseline.read_bytes()
        self.log.rename(self.root / "auth.log.1")
        self.target.write_bytes(b"changed")
        self.assertIn("Ошибка проверки logs", self.wait_cycle())
        self.assertEqual([e["event_type"] for e in self.events()], ["file_modified"])
        self.target.write_bytes(b"original")
        self.append(failure(1) + failure(2) + failure(3))
        self.wait_cycle()
        self.stop_agent(signal.SIGTERM)
        self.assertEqual([e["event_type"] for e in self.events()],
                         ["file_modified", "ssh_failed_logins"])
        self.assertEqual(self.baseline.read_bytes(), saved)
