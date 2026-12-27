import ctypes
import errno
import socket
import subprocess
import sys
import unittest
from ipaddress import IPv4Address
from pathlib import Path
from unittest.mock import patch

from hids.native import Tcp4Socket, list_tcp4_sockets
from hids.ports.listeners import Tcp4Listener, extract_tcp4_listeners


ROOT = Path(__file__).resolve().parents[1]


class NativeTcpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(["make", "native"], cwd=ROOT, check=True, timeout=30)
        lib = ctypes.CDLL(str(ROOT / "build/libhids.so"))
        cls.parse = lib.hids_parse_tcp4_line
        cls.parse.argtypes = [ctypes.c_char_p, ctypes.POINTER(Tcp4Socket)]
        cls.parse.restype = ctypes.c_int
        cls.scan = lib.hids_list_tcp4_sockets
        cls.scan.argtypes = [
            ctypes.POINTER(Tcp4Socket), ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)
        ]
        cls.scan.restype = ctypes.c_int

    def test_tcp4_layout(self):
        self.assertEqual(ctypes.sizeof(Tcp4Socket), 38)
        self.assertEqual(ctypes.alignment(Tcp4Socket), 2)
        self.assertEqual(Tcp4Socket.local_address.offset, 0)
        self.assertEqual(Tcp4Socket.remote_address.offset, 16)
        self.assertEqual(Tcp4Socket.local_port.offset, 32)
        self.assertEqual(Tcp4Socket.remote_port.offset, 34)
        self.assertEqual(Tcp4Socket.state.offset, 36)

    @patch("hids.native._tcp4_scan")
    def test_empty_snapshot(self, bind):
        bind.return_value.return_value = 0
        self.assertEqual(list_tcp4_sockets(), [])

    @patch("hids.native._tcp4_scan")
    def test_retry_discards_partial_snapshot(self, bind):
        capacities = []

        def scan(items, capacity, count):
            output = ctypes.cast(count, ctypes.POINTER(ctypes.c_size_t))
            capacities.append(capacity)
            if len(capacities) == 1:
                items[0].local_port = 123
                output[0] = capacity * 3
                return errno.ENOSPC
            items[0].local_port = 8080
            output[0] = 1
            return 0

        bind.return_value.side_effect = scan
        item, = list_tcp4_sockets()
        self.assertGreaterEqual(capacities[1], capacities[0] * 3)
        self.assertEqual(item.local_port, 8080)

    @patch("hids.native._tcp4_scan")
    def test_scan_error_reports_path(self, bind):
        bind.return_value.return_value = errno.EACCES
        with self.assertRaises(PermissionError) as error:
            list_tcp4_sockets()
        self.assertEqual(error.exception.filename, "/proc/net/tcp")

    def test_address_and_port_order(self):
        local, remote = ("0100007F", "010200C0") if sys.byteorder == "little" else (
            "7F000001", "C0000201"
        )
        line = f"  12: {local}:1F90 {remote}:01BB 01 00000000:00000000\n"
        info = Tcp4Socket()
        self.assertEqual(self.parse(line.encode(), ctypes.byref(info)), 0)
        self.assertEqual((info.local_address, info.local_port), (b"127.0.0.1", 8080))
        self.assertEqual((info.remote_address, info.remote_port), (b"192.0.2.1", 443))
        self.assertEqual(info.state, 1)

    def test_boundary_fields(self):
        info = Tcp4Socket()
        line = b"0:\tffffffff:ffff 00000000:0000 0a"
        self.assertEqual(self.parse(line, ctypes.byref(info)), 0)
        self.assertEqual((info.local_address, info.local_port), (b"255.255.255.255", 65535))
        self.assertEqual((info.remote_address, info.remote_port), (b"0.0.0.0", 0))
        self.assertEqual(info.state, 10)

    def test_malformed_rows_preserve_output(self):
        info = Tcp4Socket(local_port=42)
        before = bytes(info)
        for line in (None, b"", b"sl local_address rem_address st",
                     b"1: 00000000:0000", b"1: 0000000G:0000 00000000:0000 01",
                     b"1: 00000000:10000 00000000:0000 01",
                     b"1: 00000000:0000 00000000:-001 01",
                     b"1: 00000000:0000 00000000:0000 0AB"):
            with self.subTest(line=line):
                self.assertEqual(self.parse(line, ctypes.byref(info)), errno.EINVAL)
                self.assertEqual(bytes(info), before)

    def test_invalid_pointers(self):
        self.assertEqual(self.parse(b"", None), errno.EINVAL)
        self.assertEqual(self.scan(None, 1, ctypes.byref(ctypes.c_size_t())), errno.EINVAL)
        self.assertEqual(self.scan(None, 0, None), errno.EINVAL)

    def test_loopback_listener_and_connection(self):
        server = self.enterContext(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(3)
        port = server.getsockname()[1]
        client = self.enterContext(socket.create_connection(server.getsockname(), timeout=3))
        self.enterContext(server.accept()[0])
        count = ctypes.c_size_t()
        self.assertEqual(self.scan(None, 0, ctypes.byref(count)), errno.ENOSPC)
        self.assertGreaterEqual(count.value, 3)
        items = (Tcp4Socket * (count.value + 64))()
        items[1].local_port = 123
        self.assertEqual(self.scan(items, 1, ctypes.byref(count)), errno.ENOSPC)
        self.assertEqual(items[1].local_port, 123)
        self.assertEqual(self.scan(items, len(items), ctypes.byref(count)), 0)
        rows = {(s.local_address, s.local_port, s.remote_address, s.remote_port, s.state)
                for s in items[:count.value]}
        self.assertIn((b"127.0.0.1", port, b"0.0.0.0", 0, 10), rows)
        self.assertIn((b"127.0.0.1", port, b"127.0.0.1", client.getsockname()[1], 1), rows)

        snapshot = list_tcp4_sockets()
        matches = {(s.remote_address, s.remote_port, s.state) for s in snapshot
                   if s.local_address == b"127.0.0.1" and s.local_port == port}
        self.assertIn((b"0.0.0.0", 0, 10), matches)
        self.assertIn((b"127.0.0.1", client.getsockname()[1], 1), matches)

    def test_listener_disappears_while_connection_remains(self):
        server = self.enterContext(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(3)
        address, port = server.getsockname()
        endpoint = Tcp4Listener(IPv4Address(address), port)
        client = self.enterContext(socket.create_connection((address, port), timeout=3))
        self.enterContext(server.accept()[0])
        self.assertIn(endpoint, extract_tcp4_listeners(list_tcp4_sockets()))

        server.close()
        snapshot = list_tcp4_sockets()
        self.assertTrue(any(s.local_port == port and s.remote_port == client.getsockname()[1]
                            and s.state == 1 for s in snapshot))
        self.assertNotIn(endpoint, extract_tcp4_listeners(snapshot))
