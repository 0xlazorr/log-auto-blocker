"""Persistent block-state storage, explicit per-IP ban FSM, and BlockerService orchestrator."""

from enum import Enum
import ipaddress
import json
import logging
import math
import os
import subprocess
import tempfile
import time
from pathlib import Path

from firewall import Firewall
from parser import extract_failed_ip
from window import SlidingWindow

logger = logging.getLogger(__name__)


class BanState(Enum):
    OBSERVING = "observing"
    BANNED = "banned"
    EXPIRED = "expired"


_BAN_TRANSITIONS: dict[BanState, frozenset[BanState]] = {
    BanState.OBSERVING: frozenset({BanState.BANNED}),
    BanState.BANNED: frozenset({BanState.EXPIRED}),
    BanState.EXPIRED: frozenset({BanState.OBSERVING}),
}


class IPBanFSM:
    """Explicit finite state machine for a single IP's ban lifecycle."""

    def __init__(self) -> None:
        self._state = BanState.OBSERVING
        self.expires_at: float | None = None
        self.expired_at: float | None = None

    @property
    def state(self) -> BanState:
        return self._state

    def transition(
        self,
        next_state: BanState,
        *,
        expires_at: float | None = None,
        now: float | None = None,
    ) -> BanState:
        if next_state not in _BAN_TRANSITIONS[self._state]:
            raise ValueError(
                f"Illegal ban transition: {self._state.value} -> {next_state.value}"
            )
        self._state = next_state
        if next_state == BanState.BANNED:
            self.expires_at = expires_at
            self.expired_at = None
        elif next_state == BanState.EXPIRED:
            self.expires_at = None
            self.expired_at = now
        elif next_state == BanState.OBSERVING:
            self.expires_at = None
            self.expired_at = None
        return self._state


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
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return {}
        if not isinstance(raw, dict):
            return {}

        active: dict[str, float] = {}
        for ip, exp in raw.items():
            if not isinstance(ip, str) or isinstance(exp, bool):
                continue
            try:
                addr = ipaddress.ip_address(ip)
                if isinstance(addr, ipaddress.IPv6Address):
                    if addr.scope_id is not None:
                        addr = ipaddress.IPv6Address(addr.packed)
                    if addr.ipv4_mapped:
                        addr = addr.ipv4_mapped
                exp_f = float(exp)
            except (ValueError, TypeError):
                continue
            if not math.isfinite(exp_f) or exp_f <= ts:
                continue
            active[str(addr)] = exp_f
        return active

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
        prune_interval: float = 60.0,
        prune_every: int = 100,
    ) -> None:
        if prune_interval <= 0:
            raise ValueError("prune_interval must be > 0")
        if prune_every < 1:
            raise ValueError("prune_every must be >= 1")
        self.window = window
        self.firewall = firewall
        self.state_store = state_store
        self.prune_interval = prune_interval
        self.prune_every = prune_every
        self.active_blocks: dict[str, float] = {}
        self.ip_states: dict[str, IPBanFSM] = {}
        ts = time.time() if now is None else now
        self._last_prune = ts
        self._processed_since_prune = 0

        if self.state_store is not None:
            loaded = self.state_store.load_active(now=ts)
            for ip, expires_at in loaded.items():
                remaining = max(1, int(expires_at - ts))
                try:
                    blocked = self.firewall.block(ip, duration_seconds=remaining)
                except (subprocess.CalledProcessError, OSError, ValueError) as exc:
                    logger.warning("Failed to restore block for %s: %s", ip, exc)
                    continue
                if blocked:
                    fsm = IPBanFSM()
                    fsm.transition(BanState.BANNED, expires_at=expires_at)
                    self.ip_states[ip] = fsm
                    self.active_blocks[ip] = expires_at

    def _save_state(self, now: float) -> None:
        if self.state_store is None:
            return
        try:
            self.state_store.save_active(self.active_blocks, now=now)
        except OSError as exc:
            logger.warning("Failed to persist block state: %s", exc)

    def get_ip_state(self, ip: str) -> BanState | None:
        fsm = self.ip_states.get(ip)
        return fsm.state if fsm is not None else None

    def prune_expired(self, now: float) -> int:
        """Expire elapsed bans, prune sliding window buckets, and evict stale idle FSM entries."""
        self.window.prune(now)
        expired_bans = 0

        for ip in list(self.ip_states.keys()):
            fsm = self.ip_states[ip]
            if fsm.state == BanState.BANNED and fsm.expires_at is not None and fsm.expires_at <= now:
                fsm.transition(BanState.EXPIRED, now=now)
                self.active_blocks.pop(ip, None)
                expired_bans += 1
            elif (
                fsm.state == BanState.EXPIRED
                and fsm.expired_at is not None
                and (now - fsm.expired_at) >= self.window.window_seconds
            ):
                del self.ip_states[ip]
            elif fsm.state == BanState.OBSERVING and not self.window.has_events(ip):
                del self.ip_states[ip]

        # Clean up any orphaned active_blocks entry
        for ip in [k for k, exp in self.active_blocks.items() if exp <= now]:
            self.active_blocks.pop(ip, None)

        if expired_bans > 0:
            self._save_state(now)

        self._last_prune = now
        self._processed_since_prune = 0
        return expired_bans

    def process_line(self, line: str, ts: float | None = None) -> str | None:
        """Process one log line; return blocked IP if a new block was triggered."""
        now = time.time() if ts is None else ts
        self._processed_since_prune += 1
        if (
            self._processed_since_prune >= self.prune_every
            or (now - self._last_prune) >= self.prune_interval
        ):
            self.prune_expired(now)

        ip = extract_failed_ip(line)
        if ip is None:
            return None

        fsm = self.ip_states.get(ip)
        if fsm is None:
            fsm = IPBanFSM()
            self.ip_states[ip] = fsm

        if fsm.state == BanState.BANNED:
            if fsm.expires_at is not None and now < fsm.expires_at:
                return None
            fsm.transition(BanState.EXPIRED, now=now)
            self.active_blocks.pop(ip, None)

        if fsm.state == BanState.EXPIRED:
            fsm.transition(BanState.OBSERVING)

        if self.window.record(ip, now):
            try:
                blocked = self.firewall.block(ip)
            except (subprocess.CalledProcessError, OSError, ValueError) as exc:
                logger.warning("Failed to block %s: %s", ip, exc)
                return None
            if blocked:
                expires_at = now + self.firewall.timeout_seconds
                fsm.transition(BanState.BANNED, expires_at=expires_at)
                self.window.clear(ip)
                self.active_blocks[ip] = expires_at
                self._save_state(now)
                return ip
        return None
