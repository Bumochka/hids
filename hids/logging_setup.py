"""Console logging for the HIDS package."""

import logging
import time

from hids.config import AgentConfig


def setup_logging(config: AgentConfig) -> logging.Logger:
    """Configure the package logger before starting the agent."""
    logger = logging.getLogger("hids")
    logger.setLevel(config.log_level)
    logger.propagate = False

    # Reuse our handler on repeated setup without touching unrelated handlers.
    if not any(handler.name == "hids.console" for handler in logger.handlers):
        formatter = logging.Formatter(
            "%(asctime)s %(levelname)s %(name)s | %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ",
        )
        formatter.converter = time.gmtime
        handler = logging.StreamHandler()
        handler.name = "hids.console"
        handler.setFormatter(formatter)
        logger.addHandler(handler)

    return logger
