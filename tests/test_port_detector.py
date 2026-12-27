import json
import unittest
from ipaddress import IPv4Address

from hids.config import PortsConfig
from hids.events import Severity
from hids.native import Tcp4Socket
from hids.ports.detector import PortDetector
from hids.ports.listeners import Tcp4Listener, extract_tcp4_listeners


LOCAL = Tcp4Listener(IPv4Address("127.0.0.1"), 8080)
WILDCARD = Tcp4Listener(IPv4Address("0.0.0.0"), 8080)
OTHER = Tcp4Listener(LOCAL.address, 9090)


class PortDetectorTests(unittest.TestCase):
    def setUp(self):
        self.detector = PortDetector(PortsConfig())

    def test_first_observation_is_json_serializable(self):
        event, = self.detector.process([LOCAL])
        self.assertEqual(event.source, "ports")
        self.assertEqual(event.event_type, "unexpected_tcp_listener")
        self.assertEqual(event.severity, Severity.MEDIUM)
        self.assertEqual(json.loads(json.dumps(event.to_dict()))["details"], {
            "local_address": "127.0.0.1", "local_port": 8080,
        })

    def test_allowlist_requires_exact_address_and_port(self):
        detector = PortDetector(PortsConfig(frozenset({LOCAL})))
        self.assertEqual(detector.process([LOCAL]), [])
        events = detector.process([OTHER, LOCAL, WILDCARD])
        self.assertEqual([(e.details["local_address"], e.details["local_port"]) for e in events],
                         [("0.0.0.0", 8080), ("127.0.0.1", 9090)])

    def test_wildcard_entry_does_not_allow_loopback(self):
        detector = PortDetector(PortsConfig(frozenset({WILDCARD})))
        event, = detector.process([LOCAL, WILDCARD])
        self.assertEqual(event.details["local_address"], "127.0.0.1")

    def test_only_new_listeners_reported(self):
        self.assertEqual(len(self.detector.process([LOCAL, LOCAL])), 1)
        self.assertEqual(self.detector.process([LOCAL]), [])
        event, = self.detector.process([LOCAL, OTHER])
        self.assertEqual(event.details["local_port"], 9090)
        self.assertEqual(self.detector.process([OTHER, LOCAL]), [])

    def test_address_change_on_same_port(self):
        self.detector.process([LOCAL])
        event, = self.detector.process([WILDCARD])
        self.assertEqual(event.details["local_address"], "0.0.0.0")

    def test_closure_and_reappearance(self):
        self.detector.process([LOCAL, OTHER])
        self.assertEqual(self.detector.process([OTHER]), [])
        event, = self.detector.process([LOCAL, OTHER])
        self.assertEqual(event.details["local_port"], 8080)
        self.assertEqual(self.detector.process([]), [])
        self.assertEqual(len(self.detector.process([LOCAL, OTHER])), 2)

    def test_interrupted_snapshot_preserves_history(self):
        def interrupted():
            yield OTHER
            raise OSError("scan interrupted")

        self.detector.process([LOCAL])
        with self.assertRaises(OSError):
            self.detector.process(interrupted())
        event, = self.detector.process([LOCAL, OTHER])
        self.assertEqual(event.details["local_port"], 9090)

    def test_established_connection_does_not_hide_new_listener(self):
        row = Tcp4Socket(local_address=b"127.0.0.1", local_port=8080, state=1)
        self.assertEqual(self.detector.process(extract_tcp4_listeners([row])), [])
        row.state = 0x0A
        event, = self.detector.process(extract_tcp4_listeners([row]))
        self.assertEqual(event.details["local_port"], 8080)
