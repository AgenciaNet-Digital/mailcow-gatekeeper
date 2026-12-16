import os
import time

from mailcow_gatekeeper import health


def test_missing_heartbeat_is_unhealthy(tmp_path):
    assert health.check(str(tmp_path / "hb"), 120) == 1


def test_fresh_heartbeat_is_healthy(tmp_path):
    path = str(tmp_path / "hb")
    health.beat(path)
    assert health.check(path, 120) == 0


def test_stale_heartbeat_is_unhealthy(tmp_path):
    path = str(tmp_path / "hb")
    health.beat(path)
    old = time.time() - 600
    os.utime(path, (old, old))
    assert health.check(path, 120) == 1


def test_max_age_follows_sync_interval(monkeypatch):
    monkeypatch.setenv("SYNC_INTERVAL_SECONDS", "300")
    assert health.max_age() == 900
    monkeypatch.setenv("SYNC_INTERVAL_SECONDS", "10")
    assert health.max_age() == health.MIN_MAX_AGE
