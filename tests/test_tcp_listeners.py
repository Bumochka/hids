import unittest
from ipaddress import IPv4Address

from hids.native import Tcp4Socket
from hids.ports.listeners import Tcp4Listener, extract_tcp4_listeners


def row(address=b"127.0.0.1", port=8080, state=0x0A):
    return Tcp4Socket(local_address=address, local_port=port, state=state)


class Tcp4ListenerTests(unittest.TestCase):
    def test_empty_snapshot(self):
        self.assertEqual(extract_tcp4_listeners([]), frozenset())

    def test_non_listening_states_are_excluded(self):
        snapshot = (row(state=state) for state in (1, 2, 3, 6, 8, 11, 255))
        self.assertEqual(extract_tcp4_listeners(snapshot), frozenset())

    def test_distinct_bindings_on_same_port(self):
        listeners = extract_tcp4_listeners([
            row(b"0.0.0.0"), row(b"127.0.0.1"), row(b"192.0.2.1"),
        ])
        self.assertEqual(listeners, {
            Tcp4Listener(IPv4Address("0.0.0.0"), 8080),
            Tcp4Listener(IPv4Address("127.0.0.1"), 8080),
            Tcp4Listener(IPv4Address("192.0.2.1"), 8080),
        })

    def test_duplicate_rows_and_distinct_ports(self):
        snapshot = [row(), row(), row(port=65535), row(port=443, state=1)]
        listeners = extract_tcp4_listeners(iter(snapshot))
        self.assertEqual([item.port for item in sorted(listeners)], [8080, 65535])

    def test_result_is_independent_of_native_buffer(self):
        source = row()
        listeners = extract_tcp4_listeners([source])
        source.local_address = b"0.0.0.0"
        source.local_port = 80
        self.assertIsInstance(listeners, frozenset)
        self.assertEqual(listeners, {Tcp4Listener(IPv4Address("127.0.0.1"), 8080)})
