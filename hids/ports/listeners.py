"""Extract unique listening endpoints from a Linux TCP/IPv4 snapshot."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from ipaddress import IPv4Address

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from hids.native import Tcp4Socket


TCP_LISTEN = 0x0A


@dataclass(frozen=True, order=True)
class Tcp4Listener:
    """Local address and port, independent of the native snapshot buffer."""

    address: IPv4Address
    port: int


def extract_tcp4_listeners(snapshot: Iterable[Tcp4Socket]) -> frozenset[Tcp4Listener]:
    """Keep distinct local bindings, ignoring connections on the same port."""
    return frozenset(
        Tcp4Listener(IPv4Address(row.local_address.decode("ascii")), row.local_port)
        for row in snapshot
        if row.state == TCP_LISTEN
    )
