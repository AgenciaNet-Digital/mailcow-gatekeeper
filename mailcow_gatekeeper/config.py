"""Settings read from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass


class ConfigError(Exception):
    pass


def _env(name: str, default: str | None = None) -> str | None:
    value = os.getenv(name)
    if value is None or value.strip() == "":
        return default
    return value.strip()


def _int(name: str, default: int, minimum: int = 0) -> int:
    raw = _env(name, str(default))
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be an integer, got {raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} must be >= {minimum}, got {value}")
    return value


def _bool(name: str, default: bool = False) -> bool:
    raw = _env(name)
    if raw is None:
        return default
    if raw.lower() in ("1", "true", "yes", "on"):
        return True
    if raw.lower() in ("0", "false", "no", "off"):
        return False
    raise ConfigError(f"{name} must be true or false, got {raw!r}")


@dataclass(frozen=True)
class Config:
    policy_file: str
    sync_interval: int
    lookback_seconds: int
    dry_run: bool
    state_file: str
    map_dir: str
    postfix_map_dir: str
    docker_socket: str
    compose_project: str | None
    postfix_container: str | None
    mysql_container: str | None
    db_user: str
    db_pass: str
    db_name: str
    log_level: str
    startup_delay: int = 60

    @classmethod
    def from_env(cls) -> Config:
        db_pass = _env("DBPASS")
        if not db_pass:
            raise ConfigError("DBPASS is empty: pass DBPASS=${DBPASS} from mailcow.conf")

        return cls(
            policy_file=_env("POLICY_FILE", "/app/state/policy.yml"),
            sync_interval=_int("SYNC_INTERVAL_SECONDS", 60, minimum=5),
            lookback_seconds=_int("LOOKBACK_SECONDS", 3600),
            dry_run=_bool("DRY_RUN"),
            state_file=_env("STATE_FILE", "/app/state/state.json"),
            map_dir=_env("MAP_DIR", "/etc/postfix"),
            postfix_map_dir=_env("POSTFIX_MAP_DIR", "/opt/postfix/conf"),
            docker_socket=_env("DOCKER_SOCKET", "/var/run/docker.sock"),
            compose_project=_env("COMPOSE_PROJECT_NAME"),
            postfix_container=_env("POSTFIX_CONTAINER"),
            mysql_container=_env("MYSQL_CONTAINER"),
            db_user=_env("DBUSER", "mailcow"),
            db_pass=db_pass,
            db_name=_env("DBNAME", "mailcow"),
            log_level=_env("LOG_LEVEL", "INFO").upper(),
            startup_delay=_int("STARTUP_DELAY_SECONDS", 60),
        )
