from analyzer.parser import parse_line, parse_log_text


FAILED_ROOT = (
    "Mar 15 02:14:07 web-prod-01 sshd[1842]: "
    "Failed password for root from 203.0.113.45 port 54321 ssh2"
)
FAILED_INVALID = (
    "Mar 15 02:14:09 web-prod-01 sshd[1843]: "
    "Failed password for invalid user oracle from 203.0.113.9 port 60011 ssh2"
)
ACCEPTED_KEY = (
    "Mar 15 01:58:12 web-prod-01 sshd[1801]: "
    "Accepted publickey for alice from 198.51.100.10 port 44122 ssh2"
)
ACCEPTED_PASSWORD = (
    "Mar 15 01:58:56 web-prod-01 sshd[1803]: "
    "Accepted password for bob from 198.51.100.22 port 51200 ssh2"
)
INVALID_USER = "Mar 15 02:02:39 web-prod-01 sshd[1807]: Invalid user oracle from 203.0.113.9 port 60011"
ISO_LINE = (
    "2026-03-15T02:14:07.123456+00:00 web-prod-01 sshd[1842]: "
    "Failed password for root from 203.0.113.45 port 54321 ssh2"
)


def test_parse_failed_password_root():
    event = parse_line(FAILED_ROOT)
    assert event["event_type"] == "failed_password"
    assert event["username"] == "root"
    assert event["source_ip"] == "203.0.113.45"
    assert event["port"] == 54321
    assert event["is_failure"] is True
    assert event["is_privileged"] is True
    assert event["success"] is False
    assert event["hostname"] == "web-prod-01"


def test_parse_invalid_user_failed_password():
    event = parse_line(FAILED_INVALID)
    assert event["username"] == "oracle"
    assert event["is_invalid_user"] is True
    assert event["is_failure"] is True


def test_parse_accepted_publickey_and_password():
    key_event = parse_line(ACCEPTED_KEY)
    password_event = parse_line(ACCEPTED_PASSWORD)
    assert key_event["event_type"] == "accepted_publickey"
    assert key_event["success"] is True
    assert password_event["event_type"] == "accepted_password"
    assert password_event["username"] == "bob"


def test_parse_invalid_user_line():
    event = parse_line(INVALID_USER)
    assert event["event_type"] == "invalid_user"
    assert event["source_ip"] == "203.0.113.9"
    # invalid_user is stored, but not counted as a detection failure
    # because sshd usually logs Failed password on the next line.
    assert event["is_failure"] is False


def test_parse_iso_timestamp():
    event = parse_line(ISO_LINE)
    assert event is not None
    assert event["timestamp"].startswith("2026-03-15 02:14:07")
    assert event["username"] == "root"


def test_parse_skips_noise_and_comments():
    text = "\n".join(
        [
            "# generated sample",
            "not a log line",
            ACCEPTED_KEY,
            "Mar 15 01:58:16 web-prod-01 sshd[1802]: pam_unix(sshd:session): session opened for user alice(uid=1001) by (uid=0)",
            FAILED_ROOT,
        ]
    )
    events = parse_log_text(text)
    assert len(events) == 2
    assert events[0]["event_type"] == "accepted_publickey"
    assert events[1]["event_type"] == "failed_password"


def test_single_digit_day_and_hour():
    line = "Mar  5  1:02:03 host sshd[9]: Failed password for root from 203.0.113.1 port 22 ssh2"
    event = parse_line(line)
    assert event is not None
    assert event["timestamp"] == "2026-03-05 01:02:03"
