"""Parse Linux auth.log / sshd lines into normalized event dictionaries.

Supported syslog and ISO-8601 timestamps, plus the sshd messages that
matter for login security: failed passwords, invalid users, accepted
password/publickey logins, PAM authentication failures, and root/admin
attempts. Unrecognized lines are skipped so mixed logs stay usable.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Iterable

from analyzer.config import FAILURE_TYPES, SUCCESS_TYPES

# Syslog: "Mar 15 02:14:33 host sshd[123]: message"
# ISO:    "2026-03-15T02:14:33.123456+00:00 host sshd[123]: message"
_LINE_RE = re.compile(
    r"^(?P<timestamp>"
    r"(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{1,2}:\d{2}:\d{2})"
    r"|(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r")\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<process>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.*)$"
)

# Ordered so more specific patterns win (invalid user before generic user).
_MESSAGE_PATTERNS = (
    (
        "failed_password",
        re.compile(
            r"Failed password for invalid user (?P<username>\S+) "
            r"from (?P<ip>\S+) port (?P<port>\d+)"
        ),
        {"invalid_user": True},
    ),
    (
        "failed_password",
        re.compile(
            r"Failed password for (?P<username>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
        ),
        {},
    ),
    (
        "failed_publickey",
        re.compile(
            r"Failed publickey for invalid user (?P<username>\S+) "
            r"from (?P<ip>\S+) port (?P<port>\d+)"
        ),
        {"invalid_user": True},
    ),
    (
        "failed_publickey",
        re.compile(
            r"Failed publickey for (?P<username>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
        ),
        {},
    ),
    (
        "accepted_password",
        re.compile(
            r"Accepted password for (?P<username>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
        ),
        {},
    ),
    (
        "accepted_publickey",
        re.compile(
            r"Accepted publickey for (?P<username>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
        ),
        {},
    ),
    (
        "invalid_user",
        re.compile(r"Invalid user (?P<username>\S+) from (?P<ip>\S+)(?: port (?P<port>\d+))?"),
        {"invalid_user": True},
    ),
    (
        "max_auth_attempts",
        re.compile(
            r"maximum authentication attempts exceeded for (?:invalid user )?"
            r"(?P<username>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
        ),
        {},
    ),
    (
        "authentication_failure",
        re.compile(
            r"authentication failure;.*\brhost=(?P<ip>\S+).*\buser=(?P<username>\S+)"
        ),
        {},
    ),
    (
        "connection_closed",
        re.compile(
            r"(?:Connection closed by|Disconnected from) authenticating user "
            r"(?P<username>\S+) (?P<ip>\S+) port (?P<port>\d+)"
        ),
        {},
    ),
)

_PRIVILEGED = frozenset({"root", "admin", "administrator", "toor"})


def parse_timestamp(raw: str, default_year: int = 2026) -> datetime | None:
    """Convert a syslog or ISO timestamp into a datetime.

    Syslog stamps omit the year, so callers can pass the year that the
    log file belongs to. Sample logs in this project use 2026.
    """
    raw = raw.strip()
    iso_candidate = raw.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(iso_candidate)
    except ValueError:
        pass

    # Collapse repeated spaces so "Mar  5  1:02:03" and "Mar 15 01:02:03" both parse.
    collapsed = " ".join(raw.split())
    try:
        parsed = datetime.strptime(collapsed, "%b %d %H:%M:%S")
    except ValueError:
        return None
    return parsed.replace(year=default_year)


def parse_line(line: str, default_year: int = 2026) -> dict | None:
    """Parse one log line. Return None when the line is not an auth event."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None

    header = _LINE_RE.match(line)
    if not header:
        return None

    timestamp = parse_timestamp(header.group("timestamp"), default_year=default_year)
    if timestamp is None:
        return None

    message = header.group("message")
    process = header.group("process")

    for event_type, pattern, extras in _MESSAGE_PATTERNS:
        match = pattern.search(message)
        if not match:
            continue

        groups = match.groupdict()
        username = groups.get("username") or ""
        source_ip = groups.get("ip") or ""
        port_raw = groups.get("port")
        port = int(port_raw) if port_raw else None
        invalid_user = bool(extras.get("invalid_user")) or event_type == "invalid_user"
        success = event_type in SUCCESS_TYPES
        is_failure = event_type in FAILURE_TYPES

        return {
            "timestamp": timestamp.isoformat(sep=" "),
            "timestamp_dt": timestamp,
            "hostname": header.group("hostname"),
            "process": process,
            "pid": int(header.group("pid")) if header.group("pid") else None,
            "event_type": event_type,
            "username": username,
            "source_ip": source_ip,
            "port": port,
            "success": success,
            "is_failure": is_failure,
            "is_invalid_user": invalid_user,
            "is_privileged": username.lower() in _PRIVILEGED,
            "raw_line": line,
        }

    return None


def parse_log_text(text: str, default_year: int = 2026) -> list[dict]:
    """Parse a whole log file (or pasted text) into a list of events."""
    events = []
    for line in text.splitlines():
        event = parse_line(line, default_year=default_year)
        if event is not None:
            events.append(event)
    events.sort(key=lambda item: item["timestamp_dt"])
    return events


def parse_log_file(path: str, default_year: int = 2026) -> list[dict]:
    """Read a log file from disk and parse it."""
    with open(path, encoding="utf-8", errors="replace") as handle:
        return parse_log_text(handle.read(), default_year=default_year)


def iter_parsed_lines(lines: Iterable[str], default_year: int = 2026):
    """Yield parsed events from an iterable of lines (useful for tests)."""
    for line in lines:
        event = parse_line(line, default_year=default_year)
        if event is not None:
            yield event
