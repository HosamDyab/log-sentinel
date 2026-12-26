"""Turn raw log lines into events."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass(frozen=True)
class Event:
    kind: str  # ssh_fail, ssh_ok, sudo_fail or http
    time: datetime
    source: str
    user: str = ""
    method: str = ""
    target: str = ""
    status: int = 0
    agent: str = ""


SYSLOG = re.compile(
    r"^(?P<time>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)"
    r" \S+ (?P<process>[\w.-]+)(?:\[\d+\])?: (?P<message>.*)$")
# Usernames are chosen by the attacker, so match greedily up to the last " from <ip> port".
SSH_FAIL = re.compile(r"^Failed \S+ for (?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+")
SSH_OK = re.compile(r"^Accepted \S+ for (?P<user>.*) from (?P<ip>\S+) port \d+")
SUDO_FAIL = re.compile(r"^pam_unix\(sudo:auth\): authentication failure;.*\bruser=(?P<user>\S*)")
ACCESS = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<request>(?:[^"\\]|\\.)*)" '
    r'(?P<status>\d{3}) \S+(?: "(?:[^"\\]|\\.)*" "(?P<agent>(?:[^"\\]|\\.)*)")?')


def _syslog_time(value: str, year: int) -> datetime:
    if value[0].isdigit():
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    # Classic syslog has no year and no zone.
    return datetime.strptime(f"{year} {value}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)


def parse_line(line: str, year: int) -> Event | None:
    if match := ACCESS.match(line):
        method, _, rest = match["request"].partition(" ")
        return Event(
            "http", datetime.strptime(match["time"], "%d/%b/%Y:%H:%M:%S %z"), match["ip"],
            user=match["user"], method=method, target=rest.rpartition(" ")[0] or rest,
            status=int(match["status"]), agent=match["agent"] or "")

    match = SYSLOG.match(line)
    if not match:
        return None
    when, message = _syslog_time(match["time"], year), match["message"]
    if match["process"].startswith("sshd"):
        for kind, pattern in (("ssh_fail", SSH_FAIL), ("ssh_ok", SSH_OK)):
            if found := pattern.match(message):
                return Event(kind, when, found["ip"], user=found["user"])
    elif match["process"] == "sudo" and (found := SUDO_FAIL.match(message)):
        return Event("sudo_fail", when, "local", user=found["user"])
    return None


def parse_log(lines: Iterable[str], year: int | None = None) -> Iterator[Event]:
    """Yield events, skipping lines that are irrelevant or malformed."""
    year = year or datetime.now(timezone.utc).year
    for line in lines:
        try:
            event = parse_line(line.rstrip("\r\n"), year)
        except ValueError:
            continue
        if event:
            yield event
