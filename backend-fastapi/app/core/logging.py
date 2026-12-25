from __future__ import annotations

import logging
import sys


def configure_logging() -> None:
    """Configure minimal safe structured-style logging; avoids uvicorn payload dumps."""
    root = logging.getLogger()
    if root.handlers:
        return
    handler = logging.StreamHandler(sys.stdout)
    formatter = logging.Formatter(
        fmt="%(asctime)s %(levelname)s [%(name)s] %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )
    handler.setFormatter(formatter)
    root.setLevel(logging.INFO)
    root.addHandler(handler)
    # Keep SQLAlchemy from ever logging bound parameter values (which could contain user metadata)
    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)
