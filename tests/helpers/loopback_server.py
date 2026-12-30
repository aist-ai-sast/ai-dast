"""A disposable JSON server on loopback, for a test that needs a real HTTP peer."""

import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


@contextmanager
def json_server(answer, *, host="127.0.0.1"):
    """Serve each GET with `answer(path, headers)`, a status and a JSON body; yield the base URL."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            status, payload = answer(self.path, self.headers)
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
