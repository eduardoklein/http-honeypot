#!/usr/bin/env python3
"""Low-interaction HTTP honeypot: log every request, execute nothing."""
import json
import logging
import os
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from logging.handlers import RotatingFileHandler
from urllib.parse import unquote_plus

# Limits on what an attacker can make us read, store or run at the same time.
MAX_BODY = 4096
MAX_FIELD = 1024
MAX_HEADERS = 30
MAX_CONNECTIONS = 100
# Invented. Only /.env hands it out, so whoever sends it back has read that file.
BAIT_PASSWORD = "Wn7qLp2vX9eK"

# The fake pages are plain strings. No file is ever read from a requested path,
# so a request such as /../../etc/passwd cannot reach a real file.
LOGIN_PAGE = (
    "<!doctype html><title>Admin</title><form method=post>"
    "<input name=username><input name=password type=password>"
    "<button>Log in</button></form>"
)
PANEL_PAGE = (
    "<!doctype html><title>Dashboard</title><h1>Dashboard</h1>"
    "<ul><li>Users: 1284</li><li>Last backup: failed</li></ul>"
)
LOGIN_PATHS = ("/wp-login.php", "/phpmyadmin/", "/admin")
# Every value is invented. Nothing here works anywhere.
FAKE_PAGES = {
    "/.env": "APP_ENV=production\nADMIN_URL=/admin\nADMIN_USER=admin\nADMIN_PASSWORD=" + BAIT_PASSWORD + "\n",
    "/.git/config": "[core]\n\trepositoryformatversion = 0\n",
    "/wp-login.php": LOGIN_PAGE,
    "/phpmyadmin/": LOGIN_PAGE,
    "/admin": LOGIN_PAGE,
    "/": "<!doctype html><title>Welcome</title><h1>It works</h1>",
}

# All events go through one logger. setup_log() decides which file receives them.
log = logging.getLogger("honeypot")


# Python creates one Handler for each connection. It reads the request line and
# the headers, then calls the method named do_<HTTP method>, such as do_GET.
class Handler(BaseHTTPRequestHandler):
    # These two set the "Server" header, so the honeypot looks like nginx.
    server_version = "nginx"
    sys_version = ""
    # Seconds a silent client may hold the connection.
    timeout = 10

    def __getattr__(self, name):
        # BaseHTTPRequestHandler looks up do_<METHOD>; accept any method.
        if name.startswith("do_"):
            return self.respond
        raise AttributeError(name)

    # The whole life of a request: read it, log it, pick a fake page, answer.
    def respond(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        try:
            # Read at most MAX_BODY bytes, whatever length the client claims.
            body = self.rfile.read(max(0, min(length, MAX_BODY)))
        except OSError:
            body = b""
        # Log before answering, so a client that hangs up is still recorded.
        self.record(body)

        # Drop the query string: "/.env?x=1" gets the same page as "/.env".
        path = self.path.split("?")[0]
        page = FAKE_PAGES.get(path)
        text = unquote_plus(body.decode("utf-8", "replace"))
        # Bait chain: the password exists only in the fake /.env. Sending it to a
        # login page proves the client read that file, so show a fake dashboard.
        # unquote_plus undoes form encoding (%41 becomes A).
        if self.command == "POST" and path in LOGIN_PATHS and BAIT_PASSWORD in text:
            page = PANEL_PAGE
        # Known path: 200 with the fake page. Anything else: 404.
        payload = (page if page is not None else "Not Found").encode()
        self.send_response(200 if page is not None else 404)
        is_html = payload.startswith(b"<")
        self.send_header("Content-Type", "text/html" if is_html else "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def send_error(self, code, message=None, explain=None):
        # Malformed requests (TLS on port 80, binary probes) are data too.
        self.record(b"")
        super().send_error(code, message, explain)

    # Write one JSON object per line (JSONL), easy to read back line by line.
    def record(self, body):
        headers = getattr(self, "headers", None)
        items = list(headers.items())[:MAX_HEADERS] if headers else []
        # json.dumps escapes newlines, so an attacker cannot forge extra log lines.
        log.info(json.dumps({
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "ip": self.client_address[0],
            "method": (self.command or "")[:MAX_FIELD],
            "path": getattr(self, "path", self.requestline)[:MAX_FIELD],
            "headers": {k[:MAX_FIELD]: v[:MAX_FIELD] for k, v in items},
            "body": body.decode("utf-8", "replace"),
        }))

    # Silence the default console log, we write our own.
    def log_message(self, *args):
        pass


# Handles each connection in its own thread.
class Server(ThreadingHTTPServer):
    daemon_threads = True
    # shortcut: a global cap lets one client fill all slots; add a per-IP cap if the log shows it.
    slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

    # Runs when a connection arrives. With no free slot, close it at once.
    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    # Runs inside the thread. Free the slot even if the request fails.
    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


# A rotating file: when it is full, it is renamed and the oldest one is deleted.
def setup_log(path):
    # Disk use stays under about 550 MB.
    handler = RotatingFileHandler(path, maxBytes=50_000_000, backupCount=10)
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    return handler


# Runs only with `python3 honeypot.py`, not when the tests import the module.
if __name__ == "__main__":
    setup_log(os.environ.get("HONEYPOT_LOG", "requests.jsonl"))
    port = int(os.environ.get("HONEYPOT_PORT", 8080))
    Server(("0.0.0.0", port), Handler).serve_forever()
