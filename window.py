"""Sliding-window failure counter per IP."""

from collections import defaultdict, deque


class SlidingWindow:
    def __init__(self, threshold: int = 5, window_seconds: float = 60.0) -> None:
        self.threshold = threshold
        self.window_seconds = window_seconds
        self._events: dict[str, deque[float]] = defaultdict(deque)

    def record(self, ip: str, ts: float) -> bool:
        """Record a failure at ts; return True if threshold is reached."""
        q = self._events[ip]
        q.append(ts)
        cutoff = ts - self.window_seconds
        while q and q[0] < cutoff:
            q.popleft()
        return len(q) >= self.threshold
