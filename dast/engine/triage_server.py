#!/usr/bin/env python3
"""DAST triage server — a small Flask app for the sec team.

Serves (behind login):
  /            the editable triage board (the same board as dast/runtime/reports/triage.html, edit-enabled)
  /<path>      the whole runtime report tree as static files (read every report remotely)
  POST /api/set         update a finding's triage (status/jira/note/dup_of) — per-user attributed
  POST /api/status-add  add a configurable status (appears everywhere immediately)

Source of truth is SQLite (`dast/runtime/history.db`) + the runtime report tree; every write re-exports
triage.json and regenerates the static board, so the Drive-synced copy stays current. Reuses the engine's
own board, account and composition modules for all data ops, so this server resolves no location of its own.

Run:   pip install -r deployment/requirements.txt && python3 dast/engine/triage_server.py
Env:   TRIAGE_HOST, TRIAGE_PORT, SECRET_FILE, DAST_HIST, DAST_REPORTS, DAST_DB
Auth lives in the app (triage_users); network reachability (VPN/internal) is the operator's concern.
Login rate-limiting is handled by Flask-Limiter; the sign-in/out pages are Jinja templates
under ./templates. Run gunicorn single-worker so the in-memory limiter state is authoritative.
"""
import functools
import os
import sqlite3
import sys
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
# The composition root, the board and the account table, each imported directly. What this process needs
# resolved — the layout, the template root, the spec loader and the database handle — it resolves for
# itself through `resolve_runtime()`, the same call the CLI and the gateway make, so no second mapping of
# those names exists.
from dastlib import observability, templating as templating_mod
from dastlib.cli import composition as composition_mod
from dastlib.domain.triage_models import StatusKind
from dastlib.observability import flask_metrics, listener as listener_mod, metrics as metrics_mod
from dastlib.triage import accounts as triage_accounts, board as triage_board
from flask import (
    Flask,
    Response,
    abort,
    jsonify,
    redirect,
    request,
    send_from_directory,
    session,
    url_for,
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.middleware.proxy_fix import ProxyFix

#: This process's resolved locations, store handle and spec loader — read once at import, because a
#: server resolves its environment when it boots and not per request.
RUNTIME = composition_mod.resolve_runtime(service="dast-triage")
LAYOUT = RUNTIME.layout
LOGGER = observability.get_logger()
SURFACE = "triage"

app = Flask(__name__)
# Before any other before_request hook, so a request the login check redirects is still timed.
flask_metrics.instrument(app)


def _page(name, **values):
    """Render one of this server's own pages.

    Through the engine's template environment rather than Flask's, so every page the project renders
    comes from one mechanism rooted at one directory (`A114`). Flask's own template folder is
    therefore unused, and there is no second root for a page to be added to.
    """
    return templating_mod.render(LAYOUT.report_templates_dir, name, **values)
# Exactly one trusted proxy (Caddy) sets X-Forwarded-For/-Proto. Trust one hop so
# request.remote_addr is the real client (spoof-safe) for rate-limit keying + logging.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

# --- session secret ---
# Supplied by the deployment, which owns the file and mounts it read-only. There is deliberately no
# fallback that writes one: the only place this process could put it is HIST, and HIST is the tree
# shared with the gateway so both reach one database — group write on that directory means anything
# in it can be replaced through its parent, whatever mode the file carries. A missing key is a
# deployment that is not finished, and it says so instead of quietly creating the exposure.
_secret_file = os.environ.get("SECRET_FILE")
if not _secret_file:
    # RuntimeError, not SystemExit: gunicorn re-raises SystemExit out of the child, the worker
    # exits 1, and the arbiter respawns it forever — the container reports up while serving
    # nothing. A real exception reaches WORKER_BOOT_ERROR and halts the master, which is the
    # signal an operator needs.
    raise RuntimeError(
        "SECRET_FILE is not set. The deployment supplies the session-signing key; see the "
        "`dast_triage` role. Running from a checkout: point it at a file outside dast/runtime.",
    )
with open(_secret_file, "rb") as handle:
    app.secret_key = handle.read()
if not app.secret_key:
    raise RuntimeError(f"{_secret_file} is empty; sessions cannot be signed with it")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",            # Lax blocks cross-site POST cookies → CSRF-resistant for the API
    SESSION_COOKIE_SECURE=os.environ.get("TRIAGE_TLS", "") == "1",
    MAX_CONTENT_LENGTH=256 * 1024,            # triage notes are small; cap request bodies
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),  # absolute session timeout; re-auth after 12h
)
REPORTS = LAYOUT.reports_dir

# --- login brute-force protection (Flask-Limiter). Single gunicorn worker => the in-memory
#     store is authoritative; swap storage_uri to redis:// if the app is ever scaled out. ---
limiter = Limiter(key_func=get_remote_address, app=app, storage_uri="memory://")

def _login_user_key():
    # Second limit dimension: throttle by the submitted username so one account can't be
    # hammered from many IPs (falls back to the client IP when no username is supplied).
    return (request.form.get("username") or "").strip().lower() or get_remote_address()

def _safe_next(nxt):
    # Local path only: block protocol-relative (`//host`) and backslash (`/\host`) redirects
    # that `startswith('/')` alone would wave through to an off-site destination.
    return isinstance(nxt, str) and nxt.startswith("/") and not nxt.startswith(("//", "/\\"))

def _conn():
    c = RUNTIME.open_connection()
    try:
        c.execute("PRAGMA journal_mode=WAL")   # tolerate the always-on app + host reindex touching the db
    except Exception:
        pass
    return c

def _export_and_write_board(c):
    """Re-publish the board after a mutation: the Drive-synced export, then the static page.

    Both routes that write do this and neither may do only one — the export is what a restore reads back
    and the page is what a browser without this server loads, so a mutation that updates one leaves the
    two disagreeing about the same finding.
    """
    triage_board.triage_export(c, reports_dir=REPORTS)
    triage_board.triage_board_write(c, layout=LAYOUT, load_spec=RUNTIME.load_spec)


def _account_is_active(username):
    """Whether the signed-in account still holds access, asked once per authorized request.

    A plain connection rather than `_conn()`: that one applies the whole schema on every open, and this
    question is asked on the catch-all route too, which serves every asset of every report. The table is
    guaranteed to exist here — a session only exists because someone signed in against it.
    """
    connection = sqlite3.connect(LAYOUT.database_path)
    try:
        return triage_accounts.is_active(connection, username)
    finally:
        connection.close()


def login_required(f):
    @functools.wraps(f)
    def w(*a, **k):
        # The cookie says who; the account table says whether they still may. Checking only the cookie is
        # what let `triage userdel` withdraw the ability to SIGN IN while leaving every session it had
        # already issued fully authorized against the report tree and the disposition route.
        user = session.get("user")
        if user and _account_is_active(user):
            return f(*a, **k)
        session.clear()
        if request.path.startswith("/api/"):
            abort(401)
        return redirect(url_for("login", next=request.path))
    return w

@app.errorhandler(429)
def too_many_requests(e):
    # /login is the only rate-limited route; re-render its form with a friendly notice.
    return _page("login.html", err="Too many attempts — please wait a minute and try again."), 429

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute;100 per hour", methods=["POST"])                    # per client IP
@limiter.limit("10 per minute", key_func=_login_user_key, methods=["POST"])       # per username
def login():
    err = ""
    status = 200
    if request.method == "POST":
        u = (request.form.get("username") or "").strip()
        p = request.form.get("password") or ""
        c = _conn()
        try:
            signed_in = triage_accounts.authenticate(c, u, p)
        finally:
            c.close()
        if signed_in:
            session.permanent = True                       # bound by PERMANENT_SESSION_LIFETIME
            session["user"] = u
            LOGGER.info("auth.succeeded", surface=SURFACE, user=u, ip=get_remote_address())
            nxt = request.args.get("next", "/")
            return redirect(nxt if _safe_next(nxt) else "/")   # open-redirect guard
        metrics_mod.record_auth_failure(SURFACE)
        LOGGER.warning("auth.failed", surface=SURFACE, user=u, ip=get_remote_address())
        err, status = "Invalid credentials", 401
    return _page("login.html", err=err), status

@app.route("/logout", methods=["GET", "POST"])
def logout():
    # POST-only for the actual sign-out (CSRF-safe); GET shows a one-click confirm form.
    if request.method == "POST":
        session.clear()
        return redirect(url_for("login"))
    return _page("logout.html")

@app.route("/")
@login_required
def board():
    c = _conn()
    html = triage_board.triage_board_html(
        c, layout=LAYOUT, load_spec=RUNTIME.load_spec, edit=True, user=session["user"]
    )
    c.close()
    return Response(html, mimetype="text/html")

@app.route("/api/set", methods=["POST"])
@login_required
def api_set():
    d = request.get_json(silent=True) or {}
    fid = d.get("fid")
    c = _conn()
    if not (fid and c.execute("SELECT 1 FROM triage_findings WHERE finding_uid=?", (fid,)).fetchone()):
        c.close()
        abort(400, "unknown finding")
    kw = {}
    if "status" in d:
        if not triage_board.status_exists(c, d["status"]):
            c.close()
            abort(400, "unknown status")
        kw["status"] = d["status"]
    for k in ("jira", "note", "dup_of"):
        if k in d:
            kw[k] = (d[k] or "")[:2000]
    triage_board.triage_set(c, fid, by=session["user"], **kw)
    _export_and_write_board(c)
    c.close()
    return jsonify(ok=True)

@app.route("/api/status-add", methods=["POST"])
@login_required
def api_status_add():
    import re
    d = request.get_json(silent=True) or {}
    label = (d.get("label") or "").strip()[:40]
    if not label:
        abort(400, "label required")
    key = re.sub(r'[^a-z0-9]+', '_', label.lower()).strip('_') or "status"
    color = d.get("color") if re.match(r'^#[0-9a-fA-F]{6}$', d.get("color", "") or "") else "#0d7f8f"
    c = _conn()
    o = triage_board.next_status_order(c)
    # The primary key decides whether this label is already taken, not a SELECT before the write: gunicorn runs
    # this app with eight threads in one worker, so two requests naming one label can pass a pre-write check in
    # turn and the second would then replace the first's row — including `kind`, which drives what the board
    # does with every finding already carrying that status.
    try:
        triage_board.add_status(
            c, key=key, label=label, color=color, order_index=o, is_open=True, kind=StatusKind.PLAIN.value,
            replace=False,
        )
    except sqlite3.IntegrityError:
        c.close()
        abort(409, "exists")
    c.commit()
    _export_and_write_board(c)
    c.close()
    return jsonify(key=key, label=label, color=color, open=True, kind=StatusKind.PLAIN.value, ord=o)


def _is_ready():
    """Whether this worker can serve: the report tree is there and the database answers.

    Opened read-only, because `sqlite3.connect` creates a missing file — so a plain connect would
    answer "ready" for a store that has been removed, which is the state the probe exists to catch.
    """
    if not os.path.isdir(REPORTS):
        return False
    try:
        connection = sqlite3.connect(f"file:{LAYOUT.database_path}?mode=ro", uri=True)
    except sqlite3.Error:
        return False
    connection.close()
    return True


def _start_metrics_listener():
    """Expose the scrape and probe paths on their own port, when the deployment names one."""
    port = int(os.environ.get("DAST_METRICS_PORT", "0") or 0)
    if not port:
        return None
    metrics_mod.prime_labels(auth_surfaces=[SURFACE])
    return listener_mod.start(
        host=os.environ.get("DAST_METRICS_HOST", "0.0.0.0"), port=port, is_ready=_is_ready
    )


_start_metrics_listener()


@app.route("/<path:p>")
@login_required
def reports(p):
    # send_from_directory(safe_join) prevents path traversal; only the runtime report tree is exposed.
    return send_from_directory(REPORTS, p)

if __name__ == "__main__":
    host = os.environ.get("TRIAGE_HOST", "0.0.0.0")
    port = int(os.environ.get("TRIAGE_PORT", "8770"))
    # ensure schema + seed statuses exist
    c = _conn()
    triage_board.triage_seed(c)
    if not c.execute("SELECT COUNT(*) FROM triage_findings").fetchone()[0]:
        triage_board.triage_refresh(
            c, runs_dir=RUNTIME.layout.runs_dir, reports_dir=REPORTS, load_spec=RUNTIME.load_spec
        )
    c.close()
    print(f"dast-engine triage server on http://{host}:{port}  (reports={REPORTS})")
    app.run(host=host, port=port)
