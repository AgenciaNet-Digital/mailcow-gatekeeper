"""Entry point: python -m mailcow_gatekeeper"""

from __future__ import annotations

import logging
import signal
import sys

from .config import Config, ConfigError
from .policy import Policy, PolicyError
from .state import StateError


def _terminate(signum, _frame):
    raise SystemExit(128 + signum)


def main() -> int:
    if sys.argv[1:] == ["healthcheck"]:
        from . import health

        return health.check()

    try:
        cfg = Config.from_env()
        policy = Policy.load(cfg.policy_file)
    except (ConfigError, PolicyError) as e:
        logging.basicConfig(format="[%(asctime)s] %(levelname)s %(message)s")
        logging.critical("Configuration error: %s", e)
        return 2

    logging.basicConfig(
        level=getattr(logging, cfg.log_level, logging.INFO),
        format="[%(asctime)s] %(levelname)s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    # As PID 1 in a container, SIGTERM is ignored unless handled: exit cleanly on `docker stop`.
    signal.signal(signal.SIGTERM, _terminate)

    from .service import Service

    try:
        service = Service(cfg, policy=policy)
    except StateError as e:
        logging.critical("%s. Fix or remove the file; refusing to start with an empty list.", e)
        return 1

    try:
        service.run()
    except KeyboardInterrupt:
        pass
    except SystemExit:
        logging.info("Stopping")
    except Exception:
        logging.critical("Fatal error", exc_info=True)
        return 1
    finally:
        service.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
