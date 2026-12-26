"""Command line entry point."""

from __future__ import annotations

import argparse
import gzip
import json
import sys
from datetime import timedelta
from pathlib import Path

from . import __version__
from .detectors import SEVERITIES, Alert, Config, detect
from .parsers import Event, parse_log


def load(path: Path, year: int | None) -> list[Event]:
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
        return list(parse_log(handle, year))


def render(alerts: list[Alert], total: int) -> str:
    lines = [f"{total} events, {len(alerts)} alerts", ""]
    for a in alerts:
        # Log content is attacker controlled: do not let it send terminal escapes.
        detail = "".join(c if c.isprintable() else "?" for c in a.detail)
        lines += [f"{a.severity.upper():<9}{a.rule}  [{a.technique}]",
                  f"         {a.time:%Y-%m-%d %H:%M:%S}  {a.source}", f"         {detail[:160]}", ""]
    return "\n".join(lines).rstrip()


def main(argv: list[str] | None = None) -> int:
    defaults = Config()
    parser = argparse.ArgumentParser(
        prog="log-sentinel", description="Detect attacks in SSH (auth.log) and web access logs.",
        epilog="Exit codes: 0 no alert at or above --fail-on, 1 alert found, 2 input error.")
    parser.add_argument("logs", nargs="+", type=Path, help="log files, .gz is supported")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--window", type=int, default=5, help="sliding window in minutes (default 5)")
    parser.add_argument("--ssh-failures", type=int, default=defaults.ssh_failures)
    parser.add_argument("--not-found", type=int, default=defaults.not_found)
    parser.add_argument("--year", type=int, help="year for syslog timestamps that do not include one")
    parser.add_argument("--fail-on", choices=SEVERITIES)
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)

    try:
        events = [event for path in args.logs for event in load(path, args.year)]
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    alerts = detect(events, Config(
        window=timedelta(minutes=args.window), ssh_failures=args.ssh_failures, not_found=args.not_found))
    print(json.dumps([a.to_dict() for a in alerts], indent=2) if args.json else render(alerts, len(events)))

    if args.fail_on:
        threshold = SEVERITIES.index(args.fail_on)
        return int(any(SEVERITIES.index(a.severity) >= threshold for a in alerts))
    return 0
