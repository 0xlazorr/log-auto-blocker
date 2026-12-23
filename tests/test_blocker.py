"""Tests for Log-Driven Auto-Blocker."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from firewall import Firewall
from parser import extract_failed_ip
from state import BlockStateStore, BlockerService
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


def test_sliding_window():
    w = SlidingWindow(threshold=5, window_seconds=60.0)
    for i in range(4):
        assert w.record("192.0.2.1", 100.0 + i) is False
    assert w.record("192.0.2.1", 105.0) is True

    w2 = SlidingWindow(threshold=5, window_seconds=60.0)
    for i in range(5):
        assert w2.record("192.0.2.2", 100.0 + i * 900.0) is False


def test_firewall_cidr_allowlist_and_ipv4_ipv6_sets():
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


def test_state_persistence_across_restart(tmp_path: Path):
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
    assert len(fw2.commands_run) == 1
    assert "505s" in fw2.commands_run[0][-1]


def test_tailer_handles_rotation(tmp_path: Path):
    log = tmp_path / "auth.log"
    log.write_text("line1\n", encoding="utf-8")
    gen = tail_file(log, poll_interval=0.01, from_end=False)
    assert next(gen) == "line1"

    # Rotate file (rename old, write new file with different inode)
    rotated = tmp_path / "auth.log.1"
    log.rename(rotated)
    log.write_text("after_rotate\n", encoding="utf-8")
    assert next(gen) == "after_rotate"
    gen.close()
