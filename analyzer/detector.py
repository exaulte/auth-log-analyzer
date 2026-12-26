"""Threat detection rules for parsed SSH authentication events.

Each rule returns zero or more alert dictionaries with a severity, a
short title, and a human-readable explanation a SOC analyst (or a
recruiter) can read without opening the raw log.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from analyzer.config import DEFAULT_CONFIG, FAILURE_TYPES, SUCCESS_TYPES

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _failures(events: list[dict]) -> list[dict]:
    return [event for event in events if event.get("is_failure")]


def _window_peak(timestamps: list, window: timedelta) -> tuple[int, object, object]:
    """Return the densest count of timestamps inside any sliding window.

    timestamps must already be sorted. The classic two-pointer scan is
    O(n) and is easy to walk through on a whiteboard.
    """
    if not timestamps:
        return 0, None, None

    best = 1
    best_start = timestamps[0]
    best_end = timestamps[0]
    left = 0
    for right, current in enumerate(timestamps):
        while current - timestamps[left] > window:
            left += 1
        count = right - left + 1
        if count > best:
            best = count
            best_start = timestamps[left]
            best_end = current
    return best, best_start, best_end


def detect_brute_force(events: list[dict], config: dict) -> list[dict]:
    """Flag source IPs with many failed logins inside a sliding window."""
    threshold = config["brute_force_failures"]
    window = timedelta(minutes=config["brute_force_window_minutes"])
    by_ip: dict[str, list[dict]] = defaultdict(list)

    for event in _failures(events):
        if event.get("source_ip"):
            by_ip[event["source_ip"]].append(event)

    alerts = []
    for source_ip, ip_events in by_ip.items():
        ip_events.sort(key=lambda item: item["timestamp_dt"])
        stamps = [item["timestamp_dt"] for item in ip_events]
        peak, window_start, window_end = _window_peak(stamps, window)
        if peak < threshold:
            continue

        users = sorted({item["username"] for item in ip_events if item.get("username")})
        severity = "CRITICAL" if peak >= threshold * 2 else "HIGH"
        alerts.append(
            {
                "rule_id": "brute_force",
                "severity": severity,
                "title": f"Brute-force login attempts from {source_ip}",
                "explanation": (
                    f"{source_ip} produced {peak} failed SSH logins within "
                    f"{config['brute_force_window_minutes']} minutes "
                    f"(threshold: {threshold}). Targeted usernames: "
                    f"{', '.join(users) or 'unknown'}."
                ),
                "source_ip": source_ip,
                "username": users[0] if len(users) == 1 else None,
                "event_count": peak,
                "first_seen": window_start.isoformat(sep=" ") if window_start else None,
                "last_seen": window_end.isoformat(sep=" ") if window_end else None,
                "evidence": {
                    "peak_failures_in_window": peak,
                    "total_failures": len(ip_events),
                    "usernames": users,
                    "window_minutes": config["brute_force_window_minutes"],
                },
            }
        )
    return alerts


def detect_credential_stuffing(events: list[dict], config: dict) -> list[dict]:
    """Flag password spraying and distributed attacks on one account.

    Two related patterns share this rule:
    1. One IP tries many distinct usernames (spraying / stuffing).
    2. Many IPs fail against the same username (distributed attack).
    """
    spray_threshold = config["spray_distinct_users"]
    distributed_threshold = config["distributed_ips_per_user"]
    failures = _failures(events)

    users_by_ip: dict[str, set[str]] = defaultdict(set)
    events_by_ip: dict[str, list[dict]] = defaultdict(list)
    ips_by_user: dict[str, set[str]] = defaultdict(set)
    events_by_user: dict[str, list[dict]] = defaultdict(list)

    for event in failures:
        source_ip = event.get("source_ip")
        username = event.get("username")
        if not source_ip or not username:
            continue
        users_by_ip[source_ip].add(username)
        events_by_ip[source_ip].append(event)
        ips_by_user[username].add(source_ip)
        events_by_user[username].append(event)

    alerts = []

    for source_ip, usernames in users_by_ip.items():
        if len(usernames) < spray_threshold:
            continue
        ip_events = events_by_ip[source_ip]
        stamps = sorted(item["timestamp_dt"] for item in ip_events)
        severity = "HIGH" if len(usernames) >= spray_threshold + 3 else "MEDIUM"
        alerts.append(
            {
                "rule_id": "password_spray",
                "severity": severity,
                "title": f"Password spraying from {source_ip}",
                "explanation": (
                    f"{source_ip} attempted {len(usernames)} distinct usernames "
                    f"({', '.join(sorted(usernames))}). Trying many accounts from "
                    f"one source is a classic password-spraying / credential-stuffing pattern."
                ),
                "source_ip": source_ip,
                "username": None,
                "event_count": len(ip_events),
                "first_seen": stamps[0].isoformat(sep=" "),
                "last_seen": stamps[-1].isoformat(sep=" "),
                "evidence": {
                    "distinct_usernames": sorted(usernames),
                    "failure_count": len(ip_events),
                },
            }
        )

    for username, source_ips in ips_by_user.items():
        if len(source_ips) < distributed_threshold:
            continue
        user_events = events_by_user[username]
        stamps = sorted(item["timestamp_dt"] for item in user_events)
        alerts.append(
            {
                "rule_id": "distributed_targeting",
                "severity": "HIGH",
                "title": f"Distributed attack against account '{username}'",
                "explanation": (
                    f"{len(source_ips)} unique source IPs failed authentication "
                    f"against '{username}' ({len(user_events)} failures). "
                    f"A single account probed from many addresses often indicates "
                    f"credential stuffing or a coordinated campaign."
                ),
                "source_ip": None,
                "username": username,
                "event_count": len(user_events),
                "first_seen": stamps[0].isoformat(sep=" "),
                "last_seen": stamps[-1].isoformat(sep=" "),
                "evidence": {
                    "source_ips": sorted(source_ips),
                    "failure_count": len(user_events),
                },
            }
        )

    return alerts


def detect_privileged_targeting(events: list[dict], config: dict) -> list[dict]:
    """Highlight repeated login attempts against root or admin accounts."""
    threshold = config["privileged_attempts"]
    privileged = {name.lower() for name in config["privileged_users"]}
    by_key: dict[tuple[str, str], list[dict]] = defaultdict(list)

    for event in events:
        username = (event.get("username") or "").lower()
        source_ip = event.get("source_ip")
        if username not in privileged or not source_ip:
            continue
        if event.get("event_type") not in FAILURE_TYPES | SUCCESS_TYPES | {"invalid_user"}:
            continue
        by_key[(source_ip, username)].append(event)

    alerts = []
    for (source_ip, username), keyed_events in by_key.items():
        failures = [item for item in keyed_events if item.get("is_failure")]
        if len(failures) < threshold:
            continue
        stamps = sorted(item["timestamp_dt"] for item in keyed_events)
        successes = [item for item in keyed_events if item.get("success")]
        severity = "CRITICAL" if successes else "HIGH"
        outcome = (
            f" A successful login for '{username}' was also recorded from this IP."
            if successes
            else ""
        )
        alerts.append(
            {
                "rule_id": "privileged_targeting",
                "severity": severity,
                "title": f"Privileged account '{username}' targeted from {source_ip}",
                "explanation": (
                    f"{source_ip} made {len(failures)} failed attempts against "
                    f"privileged user '{username}'.{outcome} Repeated targeting of "
                    f"root/admin accounts is treated as high risk because a single "
                    f"success grants full control of the host."
                ),
                "source_ip": source_ip,
                "username": username,
                "event_count": len(failures),
                "first_seen": stamps[0].isoformat(sep=" "),
                "last_seen": stamps[-1].isoformat(sep=" "),
                "evidence": {
                    "failed_attempts": len(failures),
                    "successful_logins": len(successes),
                    "username": username,
                },
            }
        )
    return alerts


def detect_compromise(events: list[dict], config: dict) -> list[dict]:
    """CRITICAL alert when an IP succeeds after consecutive failures."""
    needed = config["compromise_failures"]
    by_ip: dict[str, list[dict]] = defaultdict(list)

    for event in events:
        if event.get("source_ip") and event.get("event_type") in FAILURE_TYPES | SUCCESS_TYPES:
            by_ip[event["source_ip"]].append(event)

    alerts = []
    for source_ip, ip_events in by_ip.items():
        ip_events.sort(key=lambda item: item["timestamp_dt"])
        streak = 0
        streak_users: list[str] = []
        streak_start = None

        for event in ip_events:
            if event.get("is_failure"):
                if streak == 0:
                    streak_start = event["timestamp_dt"]
                    streak_users = []
                streak += 1
                if event.get("username"):
                    streak_users.append(event["username"])
                continue

            if event.get("success") and streak >= needed:
                username = event.get("username") or "unknown"
                unique_users = sorted(set(streak_users))
                alerts.append(
                    {
                        "rule_id": "success_after_brute_force",
                        "severity": "CRITICAL",
                        "title": f"Possible compromise: {source_ip} succeeded after brute force",
                        "explanation": (
                            f"{source_ip} failed {streak} consecutive SSH logins and then "
                            f"successfully authenticated as '{username}'. This pattern is a "
                            f"strong indicator that password guessing eventually worked and "
                            f"the host may be compromised."
                        ),
                        "source_ip": source_ip,
                        "username": username,
                        "event_count": streak + 1,
                        "first_seen": streak_start.isoformat(sep=" ") if streak_start else None,
                        "last_seen": event["timestamp_dt"].isoformat(sep=" "),
                        "evidence": {
                            "consecutive_failures": streak,
                            "failed_usernames": unique_users,
                            "successful_username": username,
                            "success_event": event.get("event_type"),
                        },
                    }
                )
            streak = 0
            streak_users = []
            streak_start = None

    return alerts


def detect_threats(events: list[dict], config: dict | None = None) -> list[dict]:
    """Run every detection rule and return alerts sorted by severity."""
    merged = dict(DEFAULT_CONFIG)
    if config:
        merged.update(config)

    alerts = []
    alerts.extend(detect_brute_force(events, merged))
    alerts.extend(detect_credential_stuffing(events, merged))
    alerts.extend(detect_privileged_targeting(events, merged))
    alerts.extend(detect_compromise(events, merged))

    alerts.sort(
        key=lambda alert: (
            SEVERITY_ORDER.get(alert["severity"], 9),
            alert.get("first_seen") or "",
        )
    )
    return alerts
