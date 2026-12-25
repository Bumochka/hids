"""Parse individual OpenSSH authentication records from text logs."""

import re
from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address

_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
_RECORD = re.compile(
    r"(?P<timestamp>[A-Z][a-z]{2} {1,2}[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9]))"
    r" +(?P<hostname>\S+) +sshd(?:-session)?\[(?P<pid>[0-9]{1,10})\]: +"
    r"(?P<result>Failed|Accepted) (?P<method>password|publickey) for "
    r"(?P<invalid>invalid user )?(?P<username>\S+) "
    r"from (?P<address>[0-9a-fA-F:.]{2,45}) port (?P<port>[0-9]{1,5}) ssh2"
    r"(?P<key_info>: [^\r\n]+)?(?: \[preauth\])?"
)


@dataclass(frozen=True, kw_only=True)
class SSHAuthEvent:
    timestamp: str
    hostname: str
    pid: int
    success: bool
    method: str
    username: str
    invalid_user: bool
    source_ip: str
    source_port: int


def parse_timestamp(value: str, *, reference: datetime) -> datetime:
    """Resolve a validated log timestamp relative to a local, naive reference."""
    if value[0].isdigit():
        return datetime.fromisoformat(value)
    base = _syslog_date(value)
    candidates = []
    for year in range(reference.year - 4, reference.year + 5):
        try:
            candidates.append(base.replace(year=year))
        except ValueError:
            continue  # Feb 29 in a non-leap year
    return min(candidates, key=lambda date: abs(date - reference)).astimezone()


def _syslog_date(value: str) -> datetime:
    month, day, clock = value.split()
    # A leap year permits Feb 29. Never attach this year to the record.
    return datetime(2000, _MONTHS.index(month) + 1, int(day), *map(int, clock.split(":")))


def parse_ssh_line(line: str) -> SSHAuthEvent | None:
    """Return one authentication result, or None for unsupported or malformed lines."""
    match = _RECORD.fullmatch(line.rstrip("\r\n"))
    if match is None:
        return None

    success = match["result"] == "Accepted"
    invalid_user = match["invalid"] is not None
    if success and invalid_user:
        return None
    if match["key_info"] and match["method"] != "publickey":
        return None

    pid = int(match["pid"])
    port = int(match["port"])
    if pid == 0 or not 1 <= port <= 65535:
        return None
    try:
        stamp = match["timestamp"]
        if stamp[0].isdigit():
            datetime.fromisoformat(stamp)
        else:
            _syslog_date(stamp)
        address = ip_address(match["address"])
    except ValueError:
        return None

    return SSHAuthEvent(
        timestamp=match["timestamp"],
        hostname=match["hostname"],
        pid=pid,
        success=success,
        method=match["method"],
        username=match["username"],
        invalid_user=invalid_user,
        source_ip=str(address),
        source_port=port,
    )
