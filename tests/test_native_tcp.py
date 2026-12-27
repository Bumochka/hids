import ctypes
import errno
import socket
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class Tcp4Socket(ctypes.Structure):
    _fields_ = [
        ("local_address", ctypes.c_char * 16),
        ("remote_address", ctypes.c_char * 16),
        ("local_port", ctypes.c_uint16),
        ("remote_port", ctypes.c_uint16),
        ("state", ctypes.c_uint8),
    ]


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

    def test_address_and_port_order(self):
        local, remote = ("0100007F", "010200C0") if sys.byteorder == "little" else (
            "7F000001", "C0000201"
        )
        line = f"  12: {local}:1F90 {remote}:01BB 01 00000000:00000000\n"
        info = Tcp4Socket()
        self.assertEqual(ctypes.sizeof(info), 38)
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
