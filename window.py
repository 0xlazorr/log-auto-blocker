"""Sliding-window failure counter per IP with pruning and reset support."""

from collections import deque


class SlidingWindow:
    def __init__(self, threshold: int = 5, window_seconds: float = 60.0) -> None:
        if threshold < 1:
            raise ValueError("threshold must be >= 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be > 0")
        self.threshold = threshold
        self.window_seconds = window_seconds
        self._events: dict[str, deque[float]] = {}

    def __len__(self) -> int:
        return len(self._events)

    def record(self, ip: str, ts: float) -> bool:
        """Record a failure at ts; return True if threshold is reached."""
        q = self._events.get(ip)
        if q is None:
            q = deque()
            self._events[ip] = q
        q.append(ts)
        cutoff = ts - self.window_seconds
        while q and q[0] < cutoff:
            q.popleft()
        return len(q) >= self.threshold

    def clear(self, ip: str) -> None:
        """Clear all recorded failure timestamps for an IP."""
        self._events.pop(ip, None)

    def has_events(self, ip: str) -> bool:
        return bool(self._events.get(ip))

    def prune(self, now: float) -> int:
        """Evict expired timestamps and delete empty IP buckets; return count of removed IPs."""
        cutoff = now - self.window_seconds
        removed = 0
        for ip in list(self._events.keys()):
            q = self._events[ip]
            while q and q[0] < cutoff:
                q.popleft()
            if not q:
                del self._events[ip]
                removed += 1
        return removed
