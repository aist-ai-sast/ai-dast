"""Structured logs and Prometheus metrics for every engine process.

A process configures itself once at its composition root, then emits events through `get_logger()`
and metrics through `metrics`. Locations and organisation facts arrive as arguments to `configure()`;
nothing here resolves them.

`listener` and `flask_metrics` are imported only by the two long-lived servers, so the short-lived
CLI does not pay for them.
"""

from __future__ import annotations

from dastlib.observability.logs import (
    ALLOWED_IMPORTABLE_NAMES,
    TARGETS,
    LoggingConfigRejected,
    bind_run,
    configure,
    get_logger,
    json_formatter,
)

__all__ = [
    "ALLOWED_IMPORTABLE_NAMES",
    "TARGETS",
    "LoggingConfigRejected",
    "bind_run",
    "configure",
    "get_logger",
    "json_formatter",
]
