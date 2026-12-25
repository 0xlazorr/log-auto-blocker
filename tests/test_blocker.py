"""Tests for Log-Driven Auto-Blocker."""

import json
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from blocker import build_arg_parser, run_blocker
from firewall import Firewall, detect_protected_ips
from parser import extract_failed_ip
from state import BanState, BlockStateStore, BlockerService, IPBanFSM
from tailer import tail_file
from window import SlidingWindow


def test_parser_10_sample_lines_including_injection_and_spaces():
    samples = [
        ("Dec 23 08:00:01 host sshd[123]: Failed password for root from 192.0.2.10 port 51234 ssh2", "192.0.2.10"),
        ("Dec 23 08:00:02 host sshd[124]: Failed password for invalid user admin@foo from 198.51.100.5 port 2222 ssh2", "198.51.100.5"),
        ("2026-12-23T08:00:03Z host sshd[125]: Invalid user test_user from 2001:db8::1 port 4444", "2001:db8::1"),
        ("Dec 23 08:00:04 host sshd[126]: Accepted password for alice from 192.0.2.10 port 51235 ssh2", None),
        ("Dec 23 08:00:05 host sshd[127]: Failed password for from_1.2.3.4 from 203.0.113.9 port 9999 ssh2", "203.0.113.9"),
        # Space in username + fake log injection attempt
        ("Dec 23 08:00:06 host sshd[128]: Failed password for invalid user root from 1.2.3.4 port 22 ssh2 from 203.0.113.42 port 60000 ssh2", "203.0.113.42"),
        ("Dec 23 08:00:07 host sshd[129]: Invalid user guest user from ::ffff:198.51.100.77 port 3456 [preauth]", "198.51.100.77"),
        ("Dec 23 08:00:08 host sshd[130]: Disconnected from invalid user admin 192.0.2.88 port 54321 [preauth]", "192.0.2.88"),
        ("Dec 23 08:00:09 host sshd[131]: Connection closed by 192.0.2.10 port 51234 [preauth]", None),
        ("Dec 23 08:00:10 host systemd[1]: Started OpenBSD Secure Shell server.", None),
    ]
    for line, expected in samples:
        assert extract_failed_ip(line) == expected


def test_parser_ipv6_zone_id_injection_defense_and_sshd_session():
    # IPv6 link-local with %zone stripped cleanly
    assert (
        extract_failed_ip(
            "Dec 23 08:00:01 host sshd[10]: Failed password for root from fe80::1%eth0 port 50000 ssh2"
        )
        == "fe80::1"
    )
    # Attacker tries to ban victim 198.51.100.1 via username injection against IPv6 %zone peer
    assert (
        extract_failed_ip(
            "Dec 23 08:00:02 host sshd[11]: Failed password for invalid user bob from 198.51.100.1 port 22 ssh2: RSA from fe80::1%eth0 port 50001 ssh2"
        )
        == "fe80::1"
    )
    # Publickey ssh2: trailer accepts legitimate fingerprint and refuses to swallow 'from ... port ...'
    assert (
        extract_failed_ip(
            "Dec 23 08:00:03 host sshd[12]: Failed publickey for root from 203.0.113.55 port 4444 ssh2: RSA SHA256:abcdef123456"
        )
        == "203.0.113.55"
    )
    assert (
        extract_failed_ip(
            "Dec 23 08:00:04 host sshd[13]: Failed publickey for invalid user bob from 198.51.100.1 port 22 ssh2: RSA from UNKNOWN port 50002 ssh2"
        )
        is None
    )
    # Invalid user must not accept ssh2: suffix
    assert (
        extract_failed_ip(
            "Dec 23 08:00:05 host sshd[14]: Invalid user bob from 198.51.100.1 port 22 ssh2: fake from UNKNOWN port 50003"
        )
        is None
    )
    assert (
        extract_failed_ip(
            "Dec 23 08:00:06 host sshd[15]: Invalid user bob from 198.51.100.1 port 22 ssh2 from fe80::2%enp0s3 port 50004 [preauth]"
        )
        == "fe80::2"
    )
    # IPv4 cannot carry a %zone suffix
    assert (
        extract_failed_ip(
            "Dec 23 08:00:07 host sshd[16]: Failed password for root from 192.0.2.1%eth0 port 2222 ssh2"
        )
        is None
    )
    # OpenSSH 9.8+ sshd-session[pid] support across all patterns
    assert (
        extract_failed_ip(
            "2026-12-23T08:01:00Z host sshd-session[999]: Failed password for invalid user test from 203.0.113.88 port 31337 ssh2"
        )
        == "203.0.113.88"
    )
    assert (
        extract_failed_ip(
            "Dec 23 08:01:01 host sshd-session[1000]: Invalid user bad from 2001:db8::99%eth0 port 41414"
        )
        == "2001:db8::99"
    )
    assert (
        extract_failed_ip(
            "Dec 23 08:01:02 host sshd-session[1001]: Disconnected from authenticating user root fe80::abcd%eth0 port 51515 [preauth]"
        )
        == "fe80::abcd"
    )


def test_sliding_window_validation_clear_and_prune():
    with pytest.raises(ValueError, match="threshold"):
        SlidingWindow(threshold=0, window_seconds=60.0)
    with pytest.raises(ValueError, match="window_seconds"):
        SlidingWindow(threshold=5, window_seconds=0.0)

    w = SlidingWindow(threshold=5, window_seconds=60.0)
    for i in range(4):
        assert w.record("192.0.2.1", 100.0 + i) is False
    assert w.record("192.0.2.1", 105.0) is True
    w.clear("192.0.2.1")
    assert len(w) == 0
    assert w.record("192.0.2.1", 106.0) is False

    w2 = SlidingWindow(threshold=5, window_seconds=60.0)
    for i in range(5):
        assert w2.record("192.0.2.2", 100.0 + i * 900.0) is False
    # Pruning far in the future removes stale keys
    assert w2.prune(10000.0) == 1
    assert len(w2) == 0


def test_firewall_validation_allowlist_and_native_route_byte_order(tmp_path: Path):
    # allowlist=set() explicitly allows nothing (does NOT fall back to default loopback)
    fw_empty = Firewall(allowlist=set(), protect_host_and_gateway=False, dry_run=True)
    assert fw_empty.is_allowed("127.0.0.1") is False
    assert fw_empty.block("127.0.0.1") is True

    # allowlist=None applies default loopback protection
    fw_default = Firewall(allowlist=None, protect_host_and_gateway=False, dry_run=True)
    assert fw_default.is_allowed("127.0.0.1") is True
    assert fw_default.is_allowed("::1") is True

    fw = Firewall(
        allowlist={"127.0.0.0/8", "10.0.0.0/24", "::1/128"},
        protect_host_and_gateway=False,
        dry_run=True,
    )
    assert fw.block("127.0.0.5") is False
    assert fw.block("10.0.0.42") is False
    assert fw.block("192.0.2.99") is True
    assert fw.commands_run[-1][5] == "blocked_ipv4"
    assert fw.block("2001:db8::dead:beef") is True
    assert fw.commands_run[-1][5] == "blocked_ipv6"

    # nft identifier validation rejects bad families and injection attempts
    with pytest.raises(ValueError, match="family"):
        Firewall(table="bogus filter", protect_host_and_gateway=False)
    with pytest.raises(ValueError, match="table name"):
        Firewall(table="inet filter;drop", protect_host_and_gateway=False)
    with pytest.raises(ValueError, match="ipv4_set"):
        Firewall(ipv4_set="-badset", protect_host_and_gateway=False)
    with pytest.raises(ValueError, match="ipv6_set"):
        Firewall(ipv6_set="bad{set}", protect_host_and_gateway=False)
    with pytest.raises(ValueError, match="timeout_seconds"):
        Firewall(timeout_seconds=0, protect_host_and_gateway=False)

    # Verify detect_protected_ips decodes /proc/net/route gateway in native byte order "=I"
    gw_bytes = socket.inet_aton("192.0.2.1")
    gw_native_hex = f"{struct.unpack('=I', gw_bytes)[0]:08X}"
    fake_route = tmp_path / "route"
    fake_route.write_text(
        f"Iface\tDestination\tGateway\tFlags\neth0\t00000000\t{gw_native_hex}\t0003\n",
        encoding="utf-8",
    )
    with patch("firewall.Path", return_value=fake_route):
        protected = detect_protected_ips()
    assert "192.0.2.1" in protected


def test_ban_fsm_reentry_expiry_pruning_and_resilient_errors(tmp_path: Path):
    # Direct IPBanFSM transitions and illegal transition checks
    fsm = IPBanFSM()
    assert fsm.state == BanState.OBSERVING
    with pytest.raises(ValueError, match="Illegal ban transition"):
        fsm.transition(BanState.EXPIRED)
    fsm.transition(BanState.BANNED, expires_at=100.0)
    with pytest.raises(ValueError, match="Illegal ban transition"):
        fsm.transition(BanState.OBSERVING)
    fsm.transition(BanState.EXPIRED, now=101.0)
    fsm.transition(BanState.OBSERVING)
    assert fsm.state == BanState.OBSERVING

    # Full BlockerService lifecycle: OBSERVING -> BANNED -> EXPIRED -> OBSERVING -> BANNED
    store = BlockStateStore(tmp_path / "blocks.json")
    fw = Firewall(allowlist={"127.0.0.0/8"}, protect_host_and_gateway=False, timeout_seconds=100, dry_run=True)
    svc = BlockerService(
        SlidingWindow(threshold=2, window_seconds=60.0),
        fw,
        store,
        now=1000.0,
        prune_interval=500.0,
    )
    line = "Dec 23 08:00:01 host sshd[1]: Failed password for root from 198.51.100.9 port 22 ssh2"

    assert svc.process_line(line, ts=1000.0) is None
    assert svc.get_ip_state("198.51.100.9") == BanState.OBSERVING

    assert svc.process_line(line, ts=1005.0) == "198.51.100.9"
    assert svc.get_ip_state("198.51.100.9") == BanState.BANNED
    # Sliding window was cleared on ban
    assert not svc.window.has_events("198.51.100.9")

    # Failures while actively banned are ignored
    assert svc.process_line(line, ts=1050.0) is None
    assert len(fw.commands_run) == 1

    # Prune after ban expires -> transitions BANNED -> EXPIRED and drops from active_blocks
    assert svc.prune_expired(1106.0) == 1
    assert svc.get_ip_state("198.51.100.9") == BanState.EXPIRED
    assert "198.51.100.9" not in svc.active_blocks

    # Re-entry after expiry requires full threshold (2 fresh failures), not 1
    assert svc.process_line(line, ts=1110.0) is None
    assert svc.get_ip_state("198.51.100.9") == BanState.OBSERVING
    assert svc.process_line(line, ts=1115.0) == "198.51.100.9"
    assert svc.get_ip_state("198.51.100.9") == BanState.BANNED
    assert len(fw.commands_run) == 2

    # Resilient error handling when firewall.block raises CalledProcessError or save_active raises OSError
    bad_line = "Dec 23 08:00:01 host sshd[1]: Failed password for root from 203.0.113.77 port 22 ssh2"
    with patch.object(
        fw, "block", side_effect=subprocess.CalledProcessError(1, ["nft"])
    ):
        assert svc.process_line(bad_line, ts=1120.0) is None
        assert svc.process_line(bad_line, ts=1121.0) is None
        assert svc.get_ip_state("203.0.113.77") == BanState.OBSERVING

    with patch.object(store, "save_active", side_effect=OSError("disk full")):
        assert svc.process_line(bad_line, ts=1122.0) == "203.0.113.77"
        assert svc.get_ip_state("203.0.113.77") == BanState.BANNED


def test_state_persistence_and_corrupt_state_recovery(tmp_path: Path):
    state_file = tmp_path / "blocks.json"
    store = BlockStateStore(state_file)
    fw1 = Firewall(allowlist={"127.0.0.0/8"}, protect_host_and_gateway=False, timeout_seconds=600, dry_run=True)
    svc1 = BlockerService(SlidingWindow(threshold=2, window_seconds=60.0), fw1, store, now=1000.0)

    line = "Dec 23 08:00:01 host sshd[1]: Failed password for root from 198.51.100.9 port 22 ssh2"
    assert svc1.process_line(line, ts=1000.0) is None
    assert svc1.process_line(line, ts=1005.0) == "198.51.100.9"

    # Restart service 100s later; active block must be restored with ~505s remaining
    fw2 = Firewall(allowlist={"127.0.0.0/8"}, protect_host_and_gateway=False, timeout_seconds=600, dry_run=True)
    svc2 = BlockerService(SlidingWindow(threshold=2, window_seconds=60.0), fw2, store, now=1100.0)
    assert "198.51.100.9" in svc2.active_blocks
    assert svc2.get_ip_state("198.51.100.9") == BanState.BANNED
    assert len(fw2.commands_run) == 1
    assert "505s" in fw2.commands_run[0][-1]

    # Corrupt and non-dict JSON files must recover cleanly
    for payload in ["[]", '"string"', "42", "null", "{invalid json"]:
        state_file.write_text(payload, encoding="utf-8")
        assert store.load_active(now=1000.0) == {}

    state_file.write_bytes(b"\xff\xfe\xfd")
    assert store.load_active(now=1000.0) == {}

    # Mixed valid and corrupt entries: keep valid ones, skip invalid ones
    state_file.write_text(
        json.dumps(
            {
                "192.0.2.10": 2000.0,
                "not-an-ip": 2000.0,
                "192.0.2.11": "not-a-float",
                "192.0.2.12": True,
                "192.0.2.13": float("nan"),
                "192.0.2.14": 500.0,  # already expired
            }
        ),
        encoding="utf-8",
    )
    assert store.load_active(now=1000.0) == {"192.0.2.10": 2000.0}


def test_tailer_partial_lines_rotation_drain_truncation_and_stop(tmp_path: Path):
    log = tmp_path / "auth.log"
    stop = threading.Event()
    received: list[str] = []

    def _run():
        for line in tail_file(log, poll_interval=0.01, from_end=False, stop_event=stop):
            received.append(line)

    # Start tailing BEFORE file exists (tests FileNotFoundError wait loop)
    t = threading.Thread(target=_run, daemon=True)
    t.start()
    time.sleep(0.03)

    # Write partial line without newline -> must NOT be yielded yet
    with log.open("w", encoding="utf-8") as fh:
        fh.write("part1_")
        fh.flush()
    time.sleep(0.04)
    assert received == []

    # Complete the partial line with newline
    with log.open("a", encoding="utf-8") as fh:
        fh.write("part2\n")
        fh.flush()
    deadline = time.monotonic() + 2.0
    while len(received) < 1 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert received == ["part1_part2"]

    # Append final line to old file, immediately rotate, and write new file
    with log.open("a", encoding="utf-8") as fh:
        fh.write("before_rotate_drain\n")
        fh.flush()
    log.rename(tmp_path / "auth.log.1")
    log.write_text("after_rotate\n", encoding="utf-8")

    deadline = time.monotonic() + 2.0
    while len(received) < 3 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert received == ["part1_part2", "before_rotate_drain", "after_rotate"]

    # Truncate in place (copytruncate) with shorter content
    log.write_text("short\n", encoding="utf-8")
    deadline = time.monotonic() + 2.0
    while len(received) < 4 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert received == ["part1_part2", "before_rotate_drain", "after_rotate", "short"]

    stop.set()
    t.join(timeout=2.0)
    assert not t.is_alive()

    # Verify FileNotFoundError TOCTOU between os.stat() and Path.open() during rotation recovers cleanly
    log2 = tmp_path / "toctou.log"
    log2.write_text("first\n", encoding="utf-8")
    real_open = Path.open
    open_count = {"n": 0}

    def _flaky_open(self, *args, **kwargs):
        if self == log2:
            open_count["n"] += 1
            if open_count["n"] == 2:
                raise FileNotFoundError("simulated rotation race")
        return real_open(self, *args, **kwargs)

    stop2 = threading.Event()
    got2: list[str] = []
    with patch.object(Path, "open", _flaky_open):
        gen = tail_file(log2, poll_interval=0.01, from_end=False, stop_event=stop2)
        got2.append(next(gen))
        log2.rename(tmp_path / "toctou.log.1")
        log2.write_text("second_after_race\n", encoding="utf-8")
        got2.append(next(gen))
        stop2.set()
        gen.close()
    assert got2 == ["first", "second_after_race"]
    assert open_count["n"] >= 3


def test_blocker_cli_and_runner(tmp_path: Path):
    log = tmp_path / "auth.log"
    state_file = tmp_path / "state.json"
    log.write_text(
        "Dec 23 08:00:01 host sshd-session[1]: Failed password for root from 198.51.100.55 port 2222 ssh2\n"
        "Dec 23 08:00:02 host sshd-session[2]: Failed password for root from 198.51.100.55 port 2223 ssh2\n",
        encoding="utf-8",
    )
    stop = threading.Event()
    timer = threading.Timer(0.1, stop.set)
    timer.start()
    try:
        svc = run_blocker(
            log,
            state_file,
            threshold=2,
            window_seconds=60.0,
            timeout_seconds=300,
            allowlist={"127.0.0.0/8"},
            protect_host_and_gateway=False,
            dry_run=True,
            poll_interval=0.01,
            from_end=False,
            stop_event=stop,
        )
    finally:
        timer.cancel()

    assert "198.51.100.55" in svc.active_blocks
    assert state_file.exists()

    args = build_arg_parser().parse_args(
        ["--log", str(log), "--state", str(state_file), "--threshold", "3", "--from-start"]
    )
    assert (args.log, args.threshold, args.from_start, args.enforce) == (str(log), 3, True, False)
