# log-auto-blocker

Auth-log sliding-window intrusion blocker backed by nftables sets.

## Architecture

Tails rotated and truncated auth logs by inode with partial-line buffering, extracts client IPs from `sshd` and `sshd-session` lines with anchored regexes resistant to username and IPv6 zone-ID log injection, tracks per-IP ban lifecycles via an explicit FSM (`OBSERVING -> BANNED -> EXPIRED`), counts failures in a pruned sliding window, validates nftables identifiers while protecting local interfaces and default gateways, issues argument-list nftables commands for IPv4 and IPv6 timeout sets, and persists active bans atomically across restarts.

## Usage & Verification

```bash
python blocker.py --log /var/log/auth.log --state blocks.json --threshold 5 --window 60 --timeout 600
pytest -q tests/test_blocker.py
```
