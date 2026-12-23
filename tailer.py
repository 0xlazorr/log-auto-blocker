"""Log file tailer handling rotation and truncation."""

import os
import threading
import time
from pathlib import Path
from typing import Iterator


def tail_file(
    path: str | Path,
    poll_interval: float = 0.1,
    from_end: bool = True,
    stop_event: threading.Event | None = None,
) -> Iterator[str]:
    """Yield new lines appended to path, handling log rotation and file truncation."""
    p = Path(path)
    while not p.exists():
        if stop_event and stop_event.is_set():
            return
        time.sleep(poll_interval)

    f = p.open("r", encoding="utf-8", errors="ignore")
    inode = os.fstat(f.fileno()).st_ino
    if from_end:
        f.seek(0, os.SEEK_END)

    try:
        while not (stop_event and stop_event.is_set()):
            line = f.readline()
            if line:
                yield line.rstrip("\r\n")
                continue

            time.sleep(poll_interval)
            try:
                st = os.stat(p)
            except FileNotFoundError:
                continue

            if st.st_ino != inode or st.st_size < f.tell():
                f.close()
                f = p.open("r", encoding="utf-8", errors="ignore")
                inode = os.fstat(f.fileno()).st_ino
    finally:
        f.close()
