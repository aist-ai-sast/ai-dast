"""The scrape and probe listener: `/metrics`, `/livez` and `/readyz` on their own port.

Separate from the application's listener, so a scraper reaches them without passing through the
gateway's authorization chain — which stays as it is. These three paths carry no credential of their
own; the edge protects them with a source-address restriction, a host port that is not published
until a scraper address is configured, and — unless the deployment has been deliberately, temporarily
downgraded (`dast_metrics_require_client_cert: false`) — a pinned client certificate too.
"""

from __future__ import annotations

import json
import threading

from prometheus_client import REGISTRY, make_wsgi_app
from prometheus_client.exposition import ThreadingWSGIServer, WSGIRequestHandler, make_server

METRICS_PATH = "/metrics"
LIVENESS_PATH = "/livez"
READINESS_PATH = "/readyz"

_READY_BODY = json.dumps({"status": "ok"}).encode()
_NOT_READY_BODY = json.dumps({"status": "not ready"}).encode()


def probe_app(*, is_ready):
    """A WSGI application answering the two probes, and 404 for anything else.

    `is_ready` is called per request: readiness is whether this process can serve now.
    """

    def application(environ, start_response):
        path = environ.get("PATH_INFO", "")
        if path == LIVENESS_PATH:
            status, body = "200 OK", _READY_BODY
        elif path == READINESS_PATH:
            ready = is_ready()
            status, body = ("200 OK", _READY_BODY) if ready else ("503 Service Unavailable", _NOT_READY_BODY)
        else:
            status, body = "404 Not Found", b""
        start_response(status, [("Content-Type", "application/json"), ("Content-Length", str(len(body)))])
        return [body]

    return application


class _QuietHandler(WSGIRequestHandler):
    """The scrape server without its access log.

    The base handler writes one plain-text line per request straight to stderr, which is where this
    process's JSON records go: a scrape every few seconds would put unparseable lines through the whole
    log stream. Each request is already counted as a metric.
    """

    def log_message(self, format, *args):  # noqa: A002 — the base class names the parameter
        return


def _dispatch(metrics_app, probes):
    def application(environ, start_response):
        if environ.get("PATH_INFO", "") == METRICS_PATH:
            return metrics_app(environ, start_response)
        return probes(environ, start_response)

    return application


def start(*, host, port, is_ready, registry=REGISTRY):
    """Serve the three paths on `host:port` in a daemon thread, and return the server to shut down."""
    application = _dispatch(make_wsgi_app(registry), probe_app(is_ready=is_ready))
    server = make_server(host, port, application, ThreadingWSGIServer, handler_class=_QuietHandler)
    threading.Thread(target=server.serve_forever, daemon=True, name="dast-metrics-listener").start()
    return server
