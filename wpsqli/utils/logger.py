"""Centralized logging with rich formatting."""
import logging
from rich.logging import RichHandler


def get_logger(name="wpsqli", level=logging.INFO):
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = RichHandler(rich_tracebacks=True, show_path=False)
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        logger.setLevel(level)
    return logger
