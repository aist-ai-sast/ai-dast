"""A disposable JSON server on loopback, for a test that needs a real HTTP peer."""

import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


@contextmanager
def json_server(answer, *, post=None, host="127.0.0.1"):
    """Serve each GET with `answer(path, headers)` and each POST with `post(path, JSON body)`; yield the base URL.

    Both answer a status and a JSON body.
    """

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self._send(*answer(self.path, self.headers))

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self._send(*(post(self.path, json.loads(body or b"{}")) if post else (404, {"error": "not found"})))

        def _send(self, status, payload):
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            """Keep the request log out of the test's output."""

    server = ThreadingHTTPServer((host, 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://{host}:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
