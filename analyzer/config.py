"""Default detection thresholds.

These values are easy to explain in an interview: each rule is a count
plus an optional sliding time window. The CLI and Flask app both use
this same dictionary so results stay consistent.
"""

DEFAULT_CONFIG = {
    # Brute force: N failed logins from one IP inside the window.
    "brute_force_failures": 5,
    "brute_force_window_minutes": 10,
    # Password spraying: one IP tries this many distinct usernames.
    "spray_distinct_users": 5,
    # Credential stuffing / distributed attack: N IPs fail the same account.
    "distributed_ips_per_user": 5,
    # Privileged targeting: repeated attempts against root/admin-style accounts.
    "privileged_attempts": 3,
    "privileged_users": ("root", "admin", "administrator", "toor"),
    # Compromise: a successful login after this many consecutive failures.
    "compromise_failures": 3,
}

# Event types treated as authentication failures for detection.
# "invalid_user" is parsed and stored, but sshd usually logs it immediately
# before "Failed password for invalid user ...". Counting both would
# double-count the same attempt, so detection uses the Failed/PAM lines.
FAILURE_TYPES = frozenset(
    {
        "failed_password",
        "failed_publickey",
        "authentication_failure",
        "max_auth_attempts",
    }
)

SUCCESS_TYPES = frozenset({"accepted_password", "accepted_publickey"})
