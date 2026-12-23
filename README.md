# log-auto-blocker

Auth-log sliding-window intrusion blocker backed by nftables sets.

## Architecture

Tails rotated auth logs by inode, extracts client IPs with anchored regexes resistant to username log injection, counts failures in a sliding window, protects local interfaces and default gateways, issues argument-list nftables commands for IPv4 and IPv6 timeout sets, and persists active bans across restarts.

## Usage & Verification

```bash
pytest -q tests/test_blocker.py
```
