"""Per-request metrics for a Flask application, installed the same way on both servers.

One mechanism, because the bound it keeps is the same on both: the `endpoint` label carries the
matched route template, never the requested path. The board serves the report tree through a
catch-all rule, so a label carrying the path would put a report's URL into a metric and leave the
series unbounded.
"""

from __future__ import annotations

import time

from flask import g, request

from dastlib.observability import metrics as metrics_mod

#: The label a request that matched no route is counted under.
UNMATCHED_ENDPOINT = "unmatched"

_START_ATTRIBUTE = "_dast_request_started"


def endpoint_label(url_rule):
    """The route template a request matched, or `UNMATCHED_ENDPOINT` when it matched none."""
    return url_rule.rule if url_rule is not None else UNMATCHED_ENDPOINT


def instrument(app):
    """Count and time every request this application serves.

    Call this before the application registers any other `before_request` hook. Flask stops the chain
    at the first hook that returns a response, so a timer started after the authorization hook would
    never run for a rejected request — and a rejected request is one the process served and must count.
    """

    @app.before_request
    def _start_timer():
        setattr(g, _START_ATTRIBUTE, time.perf_counter())
        return None

    @app.after_request
    def _record(response):
        started = getattr(g, _START_ATTRIBUTE, None)
        metrics_mod.observe_http(
            endpoint=endpoint_label(request.url_rule),
            status=response.status_code,
            duration_seconds=0.0 if started is None else time.perf_counter() - started,
        )
        return response

    return app
