"""Log file tailer handling partial lines, rotation draining, truncation, and TOCTOU races."""

import os
import threading
import time
from pathlib import Path
from typing import Iterator


def _wait(stop_event: threading.Event | None, poll_interval: float) -> bool:
    if stop_event is not None:
        return stop_event.wait(poll_interval)
    time.sleep(poll_interval)
    return False


def tail_file(
    path: str | Path,
    poll_interval: float = 0.1,
    from_end: bool = True,
    stop_event: threading.Event | None = None,
) -> Iterator[str]:
    """Yield complete newline-terminated lines appended to path, handling rotation and truncation."""
    if poll_interval <= 0:
        raise ValueError("poll_interval must be > 0")

    p = Path(path)
    f = None
    while f is None:
        if stop_event and stop_event.is_set():
            return
        try:
            f = p.open("r", encoding="utf-8", errors="ignore")
        except FileNotFoundError:
            if _wait(stop_event, poll_interval):
                return

    inode = os.fstat(f.fileno()).st_ino
    if from_end:
        f.seek(0, os.SEEK_END)

    buffer = ""
    try:
        while not (stop_event and stop_event.is_set()):
            chunk = f.readline()
            if chunk:
                buffer += chunk
                if buffer.endswith("\n"):
                    yield buffer.rstrip("\r\n")
                    buffer = ""
                continue

            if _wait(stop_event, poll_interval):
                break

            try:
                st = os.stat(p)
            except FileNotFoundError:
                continue

            if st.st_ino != inode:
                # Drain any remaining complete lines from the rotated file before closing
                while True:
                    rem = f.readline()
                    if not rem:
                        break
                    buffer += rem
                    if buffer.endswith("\n"):
                        yield buffer.rstrip("\r\n")
                        buffer = ""
                try:
                    new_f = p.open("r", encoding="utf-8", errors="ignore")
                except FileNotFoundError:
                    continue
                f.close()
                f = new_f
                inode = os.fstat(f.fileno()).st_ino
                buffer = ""
            elif st.st_size < f.tell():
                # File truncated in place (e.g. copytruncate)
                f.seek(0, os.SEEK_SET)
                buffer = ""
    finally:
        f.close()
