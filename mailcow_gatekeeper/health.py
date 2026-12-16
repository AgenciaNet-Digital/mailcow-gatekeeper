"""Heartbeat file for the container health check.

The service touches the file after each sync, but only while it is working: the postfix log
stream is connected and the last access map update succeeded. The health check fails when
the file is missing or stale.
"""

from __future__ import annotations

import os
import time

HEARTBEAT_FILE = os.getenv("HEARTBEAT_FILE", "/tmp/mailcow-gatekeeper.heartbeat")
MIN_MAX_AGE = 120


def beat(path: str = HEARTBEAT_FILE) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"{time.time():.0f}\n")


def max_age() -> int:
    """Stale after three missed syncs (two minutes at least)."""
    try:
        interval = int(os.getenv("SYNC_INTERVAL_SECONDS", "60"))
    except ValueError:
        interval = 60
    return max(3 * interval, MIN_MAX_AGE)


def check(path: str = HEARTBEAT_FILE, limit: int | None = None) -> int:
    """Exit code for the health check: 0 healthy, 1 unhealthy."""
    limit = max_age() if limit is None else limit
    try:
        age = time.time() - os.stat(path).st_mtime
    except FileNotFoundError:
        print("unhealthy: no heartbeat yet")
        return 1
    if age > limit:
        print(f"unhealthy: last heartbeat {age:.0f}s ago (limit {limit}s)")
        return 1
    print(f"healthy: last heartbeat {age:.0f}s ago")
    return 0
