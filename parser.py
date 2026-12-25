"""Strict anchored regexes for auth log parsing resistant to username log injection."""

import ipaddress
import re

_SYSLOG_PREFIX = (
    r"^(?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)"
    r"\s+\S+\s+(?:sshd|sshd-session)\[\d+\]:\s+"
)
_IP_TOKEN = r"([0-9a-fA-F:.]+(?:%[A-Za-z0-9_.-]+)?)"
_PASSWORD_TRAILER = r"(?:\s+ssh2)?(?:\s+\[preauth\])?$"
_PUBLICKEY_TRAILER = (
    r"(?:\s+ssh2(?::\s+(?!.*\bfrom\s+\S+\s+port\s+\d+\b)[^\r\n]+)?)?(?:\s+\[preauth\])?$"
)
_INVALID_USER_TRAILER = r"(?:\s+\[preauth\])?$"

PATTERNS = [
    re.compile(
        _SYSLOG_PREFIX
        + r"Failed password for (?:invalid user )?.+ from "
        + _IP_TOKEN
        + r" port \d+"
        + _PASSWORD_TRAILER
    ),
    re.compile(
        _SYSLOG_PREFIX
        + r"Failed publickey for (?:invalid user )?.+ from "
        + _IP_TOKEN
        + r" port \d+"
        + _PUBLICKEY_TRAILER
    ),
    re.compile(
        _SYSLOG_PREFIX
        + r"Invalid user .+ from "
        + _IP_TOKEN
        + r" port \d+"
        + _INVALID_USER_TRAILER
    ),
    re.compile(
        _SYSLOG_PREFIX
        + r"Disconnected from (?:invalid|authenticating) user .+ "
        + _IP_TOKEN
        + r" port \d+\s+\[preauth\]$"
    ),
]


def extract_failed_ip(line: str) -> str | None:
    """Extract and normalize an IP address from a failed-login log line."""
    cleaned = line.rstrip("\r\n")
    for pat in PATTERNS:
        m = pat.match(cleaned)
        if m:
            raw_candidate = m.group(1)
            if "%" in raw_candidate:
                candidate, _zone = raw_candidate.split("%", 1)
                if ":" not in candidate:
                    return None
            else:
                candidate = raw_candidate
            try:
                ip = ipaddress.ip_address(candidate)
                if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
                    return str(ip.ipv4_mapped)
                return str(ip)
            except ValueError:
                return None
    return None
