"""Detection logic. Each detector reads the ordered events and yields alerts."""

from __future__ import annotations

import re
from collections import defaultdict, deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

from .parsers import Event

SEVERITIES = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class Config:
    window: timedelta = timedelta(minutes=5)
    ssh_failures: int = 5
    distinct_users: int = 4
    sudo_failures: int = 3
    not_found: int = 15


@dataclass(frozen=True)
class Alert:
    rule: str
    severity: str
    source: str
    time: datetime
    detail: str
    technique: str

    def to_dict(self) -> dict:
        return {**self.__dict__, "time": self.time.isoformat()}


WEB_SIGNATURES = (
    ("SQL injection attempt", re.compile(
        r"\bunion\b[\s(]+(?:all\s+)?select\b|'\s*(?:or|and)\s+['\d]+\s*=|;\s*drop\s+table\b"
        r"|\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d", re.I)),
    ("Path traversal attempt", re.compile(r"(?:\.\.[/\\]){2,}|/etc/(?:passwd|shadow)\b|\bwin\.ini\b", re.I)),
    ("Cross-site scripting attempt", re.compile(
        r"<script\b|javascript:|<\w+[^>]*\son(?:error|load|click|mouseover|focus)\s*=", re.I)),
    ("Command injection attempt", re.compile(
        r"(?:;|\||&&|`|\$\()\s*(?:cat|id|whoami|wget|curl|nc|bash|sh|ping)\b", re.I)),
    ("Log4Shell probe", re.compile(r"\$\{\s*jndi:", re.I)),
)
SCANNERS = re.compile(r"sqlmap|nikto|nuclei|gobuster|dirbuster|wpscan|masscan|zgrab|ffuf|feroxbuster", re.I)


class Window:
    """Events of one source inside a sliding time window."""

    def __init__(self, span: timedelta) -> None:
        self.span = span
        self.events: deque[Event] = deque()

    def add(self, event: Event) -> None:
        self.events.append(event)
        self.expire(event.time)

    def expire(self, now: datetime) -> None:
        while self.events and now - self.events[0].time > self.span:
            self.events.popleft()

    def __len__(self) -> int:
        return len(self.events)


def detect_ssh(events: list[Event], config: Config) -> Iterator[Alert]:
    windows: dict[str, Window] = defaultdict(lambda: Window(config.window))
    reported: set[tuple[str, str]] = set()
    for event in events:
        window = windows[event.source]
        if event.kind == "ssh_ok":
            window.expire(event.time)
            if len(window) >= config.ssh_failures:
                yield Alert(
                    "SSH login after brute force", "critical", event.source, event.time,
                    f"user '{event.user}' logged in after {len(window)} failures", "T1078")
            window.events.clear()
        elif event.kind == "ssh_fail":
            window.add(event)
            users = {e.user for e in window.events}
            if len(window) >= config.ssh_failures and (event.source, "brute") not in reported:
                reported.add((event.source, "brute"))
                yield Alert(
                    "SSH brute force", "high", event.source, event.time,
                    f"{len(window)} failures within {config.window}", "T1110.001")
            if len(users) >= config.distinct_users and (event.source, "spray") not in reported:
                reported.add((event.source, "spray"))
                yield Alert(
                    "SSH attempts across many users", "medium", event.source, event.time,
                    "users: " + ", ".join(sorted(users)), "T1110.003")


def detect_sudo(events: list[Event], config: Config) -> Iterator[Alert]:
    windows: dict[str, Window] = defaultdict(lambda: Window(config.window))
    for event in events:
        if event.kind != "sudo_fail":
            continue
        window = windows[event.user]
        window.add(event)
        if len(window) == config.sudo_failures:
            yield Alert(
                "Repeated sudo failures", "medium", event.source, event.time,
                f"user '{event.user}' failed {len(window)} times", "T1548.003")


def decode(target: str) -> str:
    """Undo URL encoding twice, since double encoding is a common filter bypass."""
    return unquote_plus(unquote_plus(target))


def detect_web(events: list[Event], config: Config) -> Iterator[Alert]:
    misses: dict[str, Window] = defaultdict(lambda: Window(config.window))
    reported: set[tuple[str, str]] = set()

    def once(source: str, rule: str) -> bool:
        if (source, rule) in reported:
            return False
        reported.add((source, rule))
        return True

    for event in events:
        if event.kind != "http":
            continue
        text = decode(event.target)
        for rule, pattern in WEB_SIGNATURES:
            haystack = f"{text} {event.agent}" if rule == "Log4Shell probe" else text
            if pattern.search(haystack) and once(event.source, rule):
                answered = 200 <= event.status < 300
                yield Alert(
                    rule, "high" if answered else "medium", event.source, event.time,
                    f"{event.method} {text} -> {event.status}", "T1190")
        if (tool := SCANNERS.search(event.agent)) and once(event.source, "scanner"):
            yield Alert(
                "Known scanner user agent", "low", event.source, event.time,
                tool.group(0).lower(), "T1595.002")
        if event.status == 404:
            misses[event.source].add(event)
            if len(misses[event.source]) >= config.not_found and once(event.source, "404"):
                yield Alert(
                    "Content discovery", "medium", event.source, event.time,
                    f"{len(misses[event.source])} responses with 404 within {config.window}", "T1595.003")


def detect(events: Iterable[Event], config: Config | None = None) -> list[Alert]:
    config = config or Config()
    ordered = sorted(events, key=lambda e: e.time)
    alerts = [alert for detector in (detect_ssh, detect_sudo, detect_web)
              for alert in detector(ordered, config)]
    return sorted(alerts, key=lambda a: (-SEVERITIES.index(a.severity), a.time))
