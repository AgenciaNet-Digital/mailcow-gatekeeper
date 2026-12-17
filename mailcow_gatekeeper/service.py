"""The long-running service: follows postfix logs and keeps the access maps up to date."""

from __future__ import annotations

import logging
import os
import time

from . import __version__, health
from .access_maps import AccessMapError, AccessMaps
from .config import Config
from .docker_api import Container, DockerClient, DockerError, NotFound, NotRunning
from .policy import Policy, PolicyError, file_signature
from .postfix_log import AddressMatcher, Candidate, LogProcessor
from .state import State, docker_ts_to_since, now, since_minus

log = logging.getLogger(__name__)

POSTFIX_SERVICE = "postfix-mailcow"
MYSQL_SERVICE = "mysql-mailcow"
DOMAINS_SQL = "SELECT domain FROM domain UNION SELECT alias_domain FROM alias_domain"
DOMAINS_TTL = 300
# Longer than postfix's maximal_queue_lifetime (5 days by default).
TRACK_MAX_AGE = 6 * 86400
MAX_BACKOFF = 300
STARTUP_MAX_BACKOFF = 60
# The container is missing or stopped: worth waiting for, not a configuration error.
UNAVAILABLE = (NotFound, NotRunning)


class LocalDomains:
    """All mailcow domains and alias domains (active or not), cached for DOMAINS_TTL seconds.

    Recipients in these domains are never discarded.
    """

    def __init__(self, cfg: Config, docker: DockerClient):
        self.cfg = cfg
        self.docker = docker
        self._matcher: AddressMatcher | None = None
        self._next_refresh = 0.0

    def _query(self) -> set[str]:
        container = self.docker.resolve(self.cfg.mysql_container, MYSQL_SERVICE, self.cfg.compose_project)
        # Credentials go through the environment, never the command line (visible in `ps`).
        script = 'c=$(command -v mariadb || command -v mysql) && exec "$c" -N -B -u "$GK_USER" -D "$GK_DB" -e "$GK_SQL"'
        code, out, err = self.docker.exec(
            container,
            ["sh", "-c", script],
            env=[
                f"MYSQL_PWD={self.cfg.db_pass}",
                f"GK_USER={self.cfg.db_user}",
                f"GK_DB={self.cfg.db_name}",
                f"GK_SQL={DOMAINS_SQL}",
            ],
            timeout=30,
        )
        if code != 0:
            raise DockerError(f"domain query failed (exit {code}): {err.strip()}")
        domains = {line.strip().lower() for line in out.splitlines() if line.strip()}
        if not domains:
            raise DockerError("domain query returned no domains")
        return domains

    def refresh(self) -> None:
        if time.monotonic() < self._next_refresh:
            return
        try:
            domains = self._query()
        except DockerError:
            if self._matcher is None:
                raise
            log.warning("Could not refresh mailcow domains, keeping the %d cached ones", len(self._matcher),
                        exc_info=True)
            self._next_refresh = time.monotonic() + 60
            return
        if self._matcher is None or len(self._matcher) != len(domains):
            log.info("Loaded %d mailcow domains", len(domains))
        self._matcher = AddressMatcher(domains)
        self._next_refresh = time.monotonic() + DOMAINS_TTL

    def __contains__(self, address: str) -> bool:
        self.refresh()
        return address in self._matcher


class Service:
    def __init__(self, cfg: Config, docker: DockerClient | None = None, policy: Policy | None = None):
        self.cfg = cfg
        self.docker = docker or DockerClient(cfg.docker_socket)
        self._policy_sig = file_signature(cfg.policy_file)
        self.policy = policy or Policy.load(cfg.policy_file)
        self.state = State.load(cfg.state_file)
        self.processor = LogProcessor(self.policy)
        self.local_domains = LocalDomains(cfg, self.docker)
        self.map = AccessMaps(cfg.map_dir, cfg.postfix_map_dir, self.docker, self._postfix)
        self._postfix_container: Container | None = None
        self._resumed = False
        self._last_sync = 0.0
        self._dry_run_seen: set[str] = set()
        self._format_warned = False
        # Health: the log stream works and the last map update succeeded.
        self._stream_ok = False
        self._map_ok = True
        self._following = ""

    def _postfix(self) -> Container:
        if self._postfix_container is None:
            self._postfix_container = self.docker.resolve(
                self.cfg.postfix_container, POSTFIX_SERVICE, self.cfg.compose_project)
        return self._postfix_container

    # --- main loop ----------------------------------------------------------

    def run(self) -> None:
        cfg = self.cfg
        log.info(
            "mailcow-gatekeeper %s starting: %d recipients listed, sync every %ds%s",
            __version__, len(self.state.recipients),
            cfg.sync_interval, " (DRY RUN: nothing will be written)" if cfg.dry_run else "",
        )
        self._log_policy("Policy loaded")
        # /tmp survives a container restart: don't report health left over from the last run.
        try:
            os.unlink(health.HEARTBEAT_FILE)
        except FileNotFoundError:
            pass
        if cfg.startup_delay:
            log.info("Waiting %ds before touching mailcow", cfg.startup_delay)
            time.sleep(cfg.startup_delay)
        self._apply_never_list()
        self._wait_for_mailcow()
        self.sync()

        backoff = 5
        while True:
            try:
                self._follow()
                log.info("Postfix log stream ended (container restarted?), reconnecting")
                self._postfix_container = None
                backoff = 5
            except TimeoutError:
                # No log line within sync_interval: a quiet server. Sync and reconnect.
                self._stream_up()
                backoff = 5
            except (DockerError, OSError) as e:
                log.error("%s; retrying in %ds", e, backoff)
                self._stream_ok = False
                self._postfix_container = None
                # With postfix gone the map update would fail with the same error: skip it.
                if not isinstance(e, UNAVAILABLE):
                    self.sync()
                time.sleep(backoff)
                backoff = min(backoff * 2, MAX_BACKOFF)
                continue
            self.sync()

    # --- policy ---------------------------------------------------------------

    def _log_policy(self, what: str) -> None:
        p = self.policy
        log.info("%s: watching %s; default expiration %s, default action %s, %d sender action rules",
                 what, ", ".join(p.watched_senders()),
                 f"{p.default_expiration_days} days" if p.default_expiration_days else "never",
                 p.default_action, len(p.actions.addresses) + len(p.actions.domains))

    def _apply_never_list(self) -> None:
        for r in self.state.remove_matching(self.policy.never_list):
            log.info("Removed %s from the list: it matches invalid_recipients.never_list", r)

    def _reload_policy(self) -> None:
        """Reload the policy file when it changed. An invalid file leaves the current policy in place."""
        path = self.cfg.policy_file
        sig = file_signature(path)
        if sig == self._policy_sig:
            return
        self._policy_sig = sig
        if sig is None:
            log.error("Policy file %s is missing; keeping the current policy", path)
            return
        try:
            policy = Policy.load(path)
        except PolicyError as e:
            log.error("%s; keeping the current policy", e)
            return
        self.policy = policy
        self.processor.policy = policy
        self._log_policy("Policy reloaded")
        self._apply_never_list()

    def _wait_for_mailcow(self) -> None:
        """Wait until MariaDB and postfix run and the domain list loads.

        After a reboot Docker starts containers with a restart policy without regard to
        depends_on, so this one often comes up before mailcow's. A failing domain query (bad
        DB settings, or MariaDB still starting) is retried too, with its error logged.
        """
        backoff = 5
        while True:
            try:
                self.local_domains.refresh()
                self._postfix()
                return
            except UNAVAILABLE as e:
                log.warning("Waiting for mailcow: %s; retrying in %ds", e, backoff)
            except DockerError as e:
                log.error("%s; retrying in %ds", e, backoff)
            self._postfix_container = None
            time.sleep(backoff)
            backoff = min(backoff * 2, STARTUP_MAX_BACKOFF)

    def _stream_up(self) -> None:
        """Note that the postfix log stream works; after an outage, apply what is pending."""
        if self._stream_ok:
            return
        self._stream_ok = True
        log.info("Following the postfix log of %s", self._following)
        if not self._map_ok:
            self.sync()

    def _since(self) -> str:
        if self._resumed and self.state.cursor:
            return self.state.cursor
        # At startup, re-read some history before the saved position so that queue IDs of
        # messages still in flight are known again. Recipients already listed are skipped.
        start = self.state.cursor or f"{int(time.time())}.0"
        self._resumed = True
        return since_minus(start, self.cfg.lookback_seconds)

    def _follow(self) -> None:
        container = self._postfix()
        self._following = container.name
        since = self._since()
        log.debug("Following logs of %s since %s", container.name, since)
        for raw in self.docker.follow_logs(container, since, read_timeout=self.cfg.sync_interval):
            self._stream_up()
            ts, _, line = raw.partition(" ")
            candidate = self.processor.feed(line)
            if candidate:
                self._handle(candidate)
            # Advance only after the line is handled: if handling fails, the line is re-read.
            cursor = docker_ts_to_since(ts)
            if cursor:
                self.state.cursor = cursor
            if time.monotonic() - self._last_sync >= self.cfg.sync_interval:
                self.sync()

    def _handle(self, c: Candidate) -> None:
        if c.recipient in self._dry_run_seen:
            return
        if c.recipient in self.local_domains:
            log.debug("Ignoring bounce for local recipient %s", c.recipient)
            return
        days = self.policy.expiration_for(c.sender)
        expiry = f"{days} days" if days else "never expires"
        if self.cfg.dry_run:
            if c.recipient not in self.state.recipients:
                self._dry_run_seen.add(c.recipient)
                log.info("[DRY RUN] Would list %s, %s (sender %s, dsn %s): %s",
                         c.recipient, expiry, c.sender, c.dsn or "-", c.reason)
            return
        result = self.state.add(c.recipient, now(), days, c.sender, f"{c.dsn} {c.reason}".strip())
        if result == "added":
            log.info("[GATEKEEPER] %s listed, %s (sender %s, dsn %s): %s",
                     c.recipient, expiry, c.sender, c.dsn or "-", c.reason)
        elif result == "extended":
            log.info("[GATEKEEPER] %s now expires %s (sender %s rule)",
                     c.recipient, self.state.recipients[c.recipient].expires_at or "never", c.sender)

    # --- periodic work ------------------------------------------------------

    def sync(self) -> None:
        self._last_sync = time.monotonic()
        self.processor.purge(TRACK_MAX_AGE)
        self._reload_policy()
        self._check_log_format()
        if not self.cfg.dry_run:
            self._sync_map_and_state()
        if self._stream_ok and self._map_ok:
            try:
                health.beat()
            except OSError as e:
                log.warning("Writing the health check heartbeat failed: %s", e)

    def _sync_map_and_state(self) -> None:
        for r in self.state.expire(now()):
            log.info("Expired: %s removed from the list", r)
        try:
            if self.map.sync(self.state.recipients, self.policy):
                log.info("Access maps updated: %d recipients listed", len(self.state.recipients))
            self._map_ok = True
        except (DockerError, OSError, AccessMapError) as e:
            # Retried at the next sync: a map file or its compiled form is out of date.
            log.error("Updating the access maps failed: %s", e)
            self._map_ok = False
            self._postfix_container = None
        try:
            self.state.save()
        except OSError as e:
            log.error("Saving state failed: %s", e)

    def _check_log_format(self) -> None:
        p = self.processor
        if not self._format_warned and p.lines_seen >= 1000 and p.lines_parsed == 0:
            self._format_warned = True
            log.warning("None of the last %d postfix log lines had the expected format "
                        "('program[pid]: QUEUEID: ...'); nothing can be detected", p.lines_seen)

    def shutdown(self) -> None:
        if self.cfg.dry_run:
            return
        try:
            self.state.save()
        except OSError as e:
            log.error("Saving state on shutdown failed: %s", e)

