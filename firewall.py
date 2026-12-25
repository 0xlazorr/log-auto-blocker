"""Firewall integration using nftables argument lists, IPv4/IPv6 sets, and gateway protection."""

import ipaddress
import re
import socket
import struct
import subprocess
from pathlib import Path

VALID_NFT_FAMILIES = frozenset({"ip", "ip6", "inet", "arp", "bridge", "netdev"})
_NFT_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,63}$")


def _validate_nft_identifier(value: str, label: str) -> str:
    if not _NFT_IDENT_RE.match(value):
        raise ValueError(f"Invalid nftables {label}: {value!r}")
    return value


def _normalize_ip(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.scope_id is not None:
            addr = ipaddress.IPv6Address(addr.packed)
        if addr.ipv4_mapped:
            return addr.ipv4_mapped
    return addr


def detect_protected_ips() -> set[str]:
    """Detect loopback, local host IPs, and default IPv4 gateway to prevent self-lockout."""
    protected = {"127.0.0.0/8", "::1/128", "fe80::/10"}
    route_file = Path("/proc/net/route")
    if route_file.exists():
        for line in route_file.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
            cols = line.split()
            if len(cols) >= 3 and cols[1] == "00000000" and cols[2] != "00000000":
                try:
                    gw_int = int(cols[2], 16)
                    gw_ip = socket.inet_ntoa(struct.pack("=I", gw_int))
                    protected.add(gw_ip)
                except (ValueError, OSError, struct.error):
                    pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            addr = str(info[4][0]).split("%")[0]
            protected.add(addr)
    except OSError:
        pass
    return protected


class Firewall:
    def __init__(
        self,
        table: str = "inet filter",
        ipv4_set: str = "blocked_ipv4",
        ipv6_set: str = "blocked_ipv6",
        timeout_seconds: int = 600,
        allowlist: set[str] | None = None,
        protect_host_and_gateway: bool = True,
        dry_run: bool = True,
    ) -> None:
        if timeout_seconds < 1:
            raise ValueError("timeout_seconds must be >= 1")
        parts = table.split()
        if len(parts) != 2:
            raise ValueError("table must be '<family> <name>', e.g. 'inet filter'")
        family, table_name = parts
        if family not in VALID_NFT_FAMILIES:
            raise ValueError(f"Unsupported nftables table family: {family!r}")
        self.table_family = family
        self.table_name = _validate_nft_identifier(table_name, "table name")
        self.ipv4_set = _validate_nft_identifier(ipv4_set, "ipv4_set")
        self.ipv6_set = _validate_nft_identifier(ipv6_set, "ipv6_set")
        self.timeout_seconds = timeout_seconds

        raw_allow = {"127.0.0.0/8", "::1/128"} if allowlist is None else set(allowlist)
        if protect_host_and_gateway:
            raw_allow |= detect_protected_ips()
        self.allowed_networks = [ipaddress.ip_network(entry, strict=False) for entry in raw_allow]
        self.dry_run = dry_run
        self.commands_run: list[list[str]] = []

    def is_allowed(self, ip: str) -> bool:
        addr = _normalize_ip(ip)
        return any(addr in net for net in self.allowed_networks)

    def block(self, ip: str, duration_seconds: int | None = None) -> bool:
        addr = _normalize_ip(ip)
        if self.is_allowed(str(addr)):
            return False

        dur = max(1, int(self.timeout_seconds if duration_seconds is None else duration_seconds))
        target_set = self.ipv4_set if addr.version == 4 else self.ipv6_set
        cmd = [
            "nft",
            "add",
            "element",
            self.table_family,
            self.table_name,
            target_set,
            f"{{ {addr} timeout {dur}s }}",
        ]
        self.commands_run.append(cmd)
        if not self.dry_run:
            subprocess.run(cmd, check=True)
        return True
