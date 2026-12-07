"""A blind file-read sink for the php-filter-chains-oracle release check: each POST runs
`file_get_contents($f)` in its own PHP process under a 2 MB limit and answers 500 when PHP dies, 200
otherwise — the only signal the oracle reads. One process per request, because PHP 8.4 exceeding its
hard memory limit kills the whole process, which would take `php -S` down with the first probe."""
import subprocess
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer


class Sink(BaseHTTPRequestHandler):
    def do_POST(self):
        form = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        path = form.get("f", [""])[0]
        run = subprocess.run(["php", "-d", "memory_limit=2M", "-r", "file_get_contents($argv[1]);", path],
                             capture_output=True, timeout=30)
        self.send_response(500 if run.returncode else 200)
        self.end_headers()

    def log_message(self, *_args):
        pass

HTTPServer(("127.0.0.1", int(sys.argv[1])), Sink).serve_forever()
