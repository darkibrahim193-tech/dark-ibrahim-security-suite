"""Logging helpers for DARK CORS INSPECTOR.

Standard-library logging only — no extra dependencies. Log records go
to stderr so report files and stdout output stay clean.
"""

import logging
import sys

_DEFAULT_FORMAT = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"


def get_logger(name: str = "dark-cors-inspector", level: int = logging.INFO) -> logging.Logger:
    """Return a configured logger (handlers added only once)."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter(_DEFAULT_FORMAT))
        logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False
    return logger


def setup_logger(verbose: bool = False) -> logging.Logger:
    """Configure the tool logger; verbose mode enables DEBUG output."""
    return get_logger(level=logging.DEBUG if verbose else logging.INFO)
