"""Structured application logging configuration."""

import logging
import sys


def configure_logging(level: str = "INFO") -> None:
    """Configure root console logging with a consistent format."""
    resolved_level = getattr(logging, level.upper(), logging.INFO)
    logging.basicConfig(
        level=resolved_level,
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        stream=sys.stdout,
        force=True,
    )
    # Reduce noisy framework loggers slightly in default dev mode
    logging.getLogger("uvicorn.access").setLevel(resolved_level)
