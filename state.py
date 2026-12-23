"""Persistent block-state storage and log-driven BlockerService orchestrator."""

import json
import os
import tempfile
import time
from pathlib import Path

from firewall import Firewall
from parser import extract_failed_ip
from window import SlidingWindow


class BlockStateStore:
    """Persist active IP bans across restarts using atomic file replacement."""

    def __init__(self, state_path: str | Path) -> None:
        self.state_path = Path(state_path)

    def load_active(self, now: float | None = None) -> dict[str, float]:
        ts = time.time() if now is None else now
        if not self.state_path.exists():
            return {}
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        return {ip: float(exp) for ip, exp in raw.items() if float(exp) > ts}

    def save_active(self, active: dict[str, float], now: float | None = None) -> None:
        ts = time.time() if now is None else now
        filtered = {ip: exp for ip, exp in active.items() if exp > ts}
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".block_state_", dir=str(self.state_path.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(filtered, f, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.state_path)
        except Exception:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise


class BlockerService:
    def __init__(
        self,
        window: SlidingWindow,
        firewall: Firewall,
        state_store: BlockStateStore | None = None,
        now: float | None = None,
    ) -> None:
        self.window = window
        self.firewall = firewall
        self.state_store = state_store
        self.active_blocks: dict[str, float] = {}

        if self.state_store is not None:
            ts = time.time() if now is None else now
            self.active_blocks = self.state_store.load_active(now=ts)
            for ip, expires_at in list(self.active_blocks.items()):
                remaining = max(1, int(expires_at - ts))
                if not self.firewall.block(ip, duration_seconds=remaining):
                    self.active_blocks.pop(ip, None)

    def process_line(self, line: str, ts: float | None = None) -> str | None:
        """Process one log line; return blocked IP if a new block was triggered."""
        now = time.time() if ts is None else ts
        ip = extract_failed_ip(line)
        if ip is None:
            return None
        if self.active_blocks.get(ip, 0.0) > now:
            return None
        if self.window.record(ip, now):
            if self.firewall.block(ip):
                self.active_blocks[ip] = now + self.firewall.timeout_seconds
                if self.state_store is not None:
                    self.state_store.save_active(self.active_blocks, now=now)
                return ip
        return None
