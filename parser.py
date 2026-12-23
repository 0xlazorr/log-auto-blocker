"""Strict anchored regexes for auth log parsing resistant to username log injection."""

import ipaddress
import re

_SYSLOG_PREFIX = r"^(?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+\S+\s+sshd\[\d+\]:\s+"
_TRAILER = r"(?:\s+ssh2(?::\s+.+)?)?(?:\s+\[preauth\])?$"

PATTERNS = [
    re.compile(_SYSLOG_PREFIX + r"Failed (?:password|publickey) for (?:invalid user )?.+ from ([0-9a-fA-F:.]+) port \d+" + _TRAILER),
    re.compile(_SYSLOG_PREFIX + r"Invalid user .+ from ([0-9a-fA-F:.]+) port \d+" + _TRAILER),
    re.compile(_SYSLOG_PREFIX + r"Disconnected from (?:invalid|authenticating) user .+ ([0-9a-fA-F:.]+) port \d+\s+\[preauth\]$"),
]


def extract_failed_ip(line: str) -> str | None:
    """Extract and normalize an IP address from a failed-login log line."""
    for pat in PATTERNS:
        m = pat.match(line)
        if m:
            candidate = m.group(1)
            try:
                ip = ipaddress.ip_address(candidate)
                if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
                    return str(ip.ipv4_mapped)
                return str(ip)
            except ValueError:
                return None
    return None
