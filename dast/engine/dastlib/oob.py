"""Per-job out-of-band callback registration, polling, attribution, and staging."""

from __future__ import annotations

import dataclasses
import glob
import json
import os
import re
import shlex
import signal
import subprocess
import time
import uuid
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from importlib.resources import files as package_files
from pathlib import Path, PurePosixPath
from urllib.parse import quote, unquote, urlsplit

from dastlib import kernel as kernel_mod, oob_shared as oob_shared_mod, run_folder
from dastlib.oob_shared import SharedAction

#: The run-level directory the per-job channel directories sit under.
ARTIFACT_DIR = "oob"

#: The job id Phase 0's reachability probe registers under. No check reads its channel; what does read
#: the RECORD is `run_has_no_channel`, which the plan and `callback_for` both consult, so the run's
#: channel state is decided once.
PROBE_JOB_ID = "_probe"

#: A payload domain must appear within this many seconds of the client starting, or the channel is
#: unavailable for this job. Registration is a single HTTPS round trip; a wait longer than this is a
#: network that is not going to answer.
BIND_TIMEOUT_SECONDS = 45

#: How long a poll listens by default. The client's own poll interval is 5s, so this is several polls —
#: long enough for an interaction already buffered on the server, short enough to sit inside one tool call.
POLL_SECONDS = 20

#: Grace between asking the client to stop and killing it. It persists its session on SIGINT, so a client
#: killed before that writes no session and the job loses its channel.
SHUTDOWN_GRACE_SECONDS = 10

#: What a hostname may be made of. The payload domain arrives as the sole content of the client's
#: payload-store file, so this rejects a truncated or non-hostname write rather than finding a domain
#: inside prose.
_DOMAIN_CHARACTERS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789.-")


#: interactsh serves ``-http-directory`` below this path segment.
STAGE_URL_SEGMENT = "s"

#: How long a staging transfer may take before it is a transport that is not going to answer.
STAGE_TIMEOUT_SECONDS = 120


class OobError(Exception):
    """The channel cannot serve this request, with the reason a check records as its gating artifact."""


class ChannelStatus(StrEnum):
    """Where one job's callback channel stands, as its channel file records it."""

    BOUND = "bound"
    UNBOUND = "unbound"
    UNAVAILABLE = "unavailable"


@dataclasses.dataclass(frozen=True)
class Channel:
    """What one job's callback channel is, and whether it is usable."""

    domain: str
    correlation_id: str
    bound_at: str
    status: ChannelStatus
    detail: str

    @property
    def usable(self):
        return self.status == ChannelStatus.BOUND and bool(self.domain)

    def to_dict(self):
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class Interactions:
    """What a poll found, and what it could not read.

    The unreadable count is carried rather than dropped: this function's whole job is telling "nothing
    arrived" from "something arrived and could not be parsed", and a silent `continue` collapses the two
    into the answer a check reads as evidence about the target.
    """

    rows: tuple
    unreadable: int


def channel_dir(runs_dir, run_id, job_id):
    """Where one job's channel lives. A directory per job, so no two jobs share a file."""
    return run_folder.artifact_file(runs_dir, run_id, ARTIFACT_DIR, _safe_job(job_id))


def session_file(runs_dir, run_id, job_id):
    """The client's own session: the private key and correlation id a later poll resumes from."""
    return os.path.join(channel_dir(runs_dir, run_id, job_id), "session.yaml")


def channel_file(runs_dir, run_id, job_id):
    """What was registered for this job, and when."""
    return os.path.join(channel_dir(runs_dir, run_id, job_id), "channel.json")


def interactions_file(runs_dir, run_id, job_id):
    """Every interaction this job's polls have seen, de-duplicated, redacted, append-only."""
    return os.path.join(channel_dir(runs_dir, run_id, job_id), "interactions.jsonl")


def reached_file(runs_dir, run_id, job_id):
    """That a session went to this job's channel, and for what."""
    return os.path.join(channel_dir(runs_dir, run_id, job_id), "reached.json")


def record_reach(runs_dir, run_id, job_id, action, *, refused=False):
    """Record a channel request and whether it was refused; ignore unknown runs."""
    if not os.path.isdir(run_folder.run_dir(runs_dir, run_id)):
        return
    stored = kernel_mod.jload(reached_file(runs_dir, run_id, job_id), default=False)
    reaches = list(stored.get("reaches") or []) if isinstance(stored, dict) else []
    reaches.append({"action": str(action), "at": kernel_mod.now_iso(), "refused": bool(refused)})
    kernel_mod.jdump(reached_file(runs_dir, run_id, job_id), {"reaches": reaches})


def _reaches(runs_dir, run_id, job_id):
    stored = kernel_mod.jload(reached_file(runs_dir, run_id, job_id), default=False)
    return list(stored.get("reaches") or []) if isinstance(stored, dict) else []


def reached(runs_dir, run_id, job_id):
    """Whether this job's session went to its channel at all."""
    return bool(_reaches(runs_dir, run_id, job_id))


def refused(runs_dir, run_id, job_id):
    """Whether the channel turned this job down — the answer that means nothing was tested."""
    return any(row.get("refused") for row in _reaches(runs_dir, run_id, job_id))


def _client_output_file(runs_dir, run_id, job_id):
    return os.path.join(channel_dir(runs_dir, run_id, job_id), "client.jsonl")


def _client_log_file(runs_dir, run_id, job_id):
    return os.path.join(channel_dir(runs_dir, run_id, job_id), "client.log")


def _client_payload_file(runs_dir, run_id, job_id):
    """Where `-psf` makes the client write the payload domain it registered — as data, on its own."""
    return os.path.join(channel_dir(runs_dir, run_id, job_id), "client-payload.txt")


def validate_job(job_id):
    """Refuse a job id that cannot name a directory, before anything is built from it."""
    return _safe_job(job_id)


def _safe_job(job_id):
    """A job id as one path segment, refusing anything that could leave the channel directory."""
    value = str(job_id or "").strip()
    if not value or value in {".", ".."} or "/" in value or "\\" in value:
        raise OobError(f"job id {job_id!r} is not usable as a channel directory name")
    return value


def _safe_segment(value, what):
    """Return one shell-safe path segment that cannot leave its relay directory."""
    text = str(value or "")
    if (
        not text
        or text in {".", ".."}
        or text.startswith("-")
        or any(
            char.isspace() or ord(char) < 32 or ord(char) == 127 or char in "/\\;`$|&<>\"'(){}[]*?!#" for char in text
        )
    ):
        raise OobError(f"{what} {value!r} is not usable as one path segment")
    return text


def staged_file(runs_dir, run_id, job_id):
    """What this job has put on the relay, so a later cleanup removes exactly that and nothing else."""
    return os.path.join(channel_dir(runs_dir, run_id, job_id), "staged.json")


def _stage_settings(transport):
    """Return complete staging transport settings; refuse absent or partial declarations."""
    settings = {key: str((transport or {}).get(key) or "").strip() for key in ("host", "user", "key", "root")}
    # Not required: an organisation can serve staged files without running the raw listener, and the
    # listener's absence is a lead naming it rather than a reason to refuse every staging call.
    settings["listener_unit"] = str((transport or {}).get("listener_unit") or "").strip()
    settings["ntlm_logs"] = str((transport or {}).get("ntlm_logs") or "").strip()
    if not any(settings.values()):
        raise OobError(
            "this organisation declares no `oob.stage_ref`, so the engine cannot put a file in the "
            "relay's document root; a payload needing a served file is an inconclusive lead naming "
            "that file"
        )
    missing = sorted(key for key, value in settings.items() if not value and key not in ("listener_unit", "ntlm_logs"))
    if missing:
        raise OobError(
            f"the relay's credentials-store entry is missing {', '.join(missing)}, so the file has nowhere to go"
        )
    return settings


def _ssh_base(settings):
    """Return the non-interactive, explicit-identity SSH prefix for staging calls."""
    return [
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=15",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-i",
        os.path.expanduser(settings["key"]),
    ]


def _remote_prefix(settings, run_id, job_id):
    """The directory this job owns on the relay — the only place it may write or remove."""
    return "/".join([settings["root"].rstrip("/"), _safe_segment(run_id, "run id"), _safe_segment(job_id, "job id")])


def _run_transport(argv, what):
    """Run one bounded transport command and raise with its concrete failure."""
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=STAGE_TIMEOUT_SECONDS)
    except FileNotFoundError:
        raise OobError(f"{what}: {argv[0]} is not installed on this host") from None
    except subprocess.TimeoutExpired:
        raise OobError(f"{what}: the relay did not answer within {STAGE_TIMEOUT_SECONDS}s") from None
    if done.returncode != 0:
        detail = (done.stderr or done.stdout or "").strip().splitlines()
        raise OobError(f"{what}: {detail[-1] if detail else f'exit {done.returncode}'}")
    return done.stdout


#: The one prefix that is NOT scoped to a run. The JNDI reference object the relay serves names a
#: fixed `javaCodeBase`, because an LDAP entry cannot know which run is asking — so the class it points
#: at lives here. Everything else belongs under its run, and this is deliberately the only exception.
STAGE_SHARED_PREFIX = "jndi"


def _shared_owner(settings, run_id, job_id, name):
    return f"{_remote_prefix(settings, run_id, job_id)}/.oob-shared/{name}"


def _shared_command(action, settings, owner, public, upload=""):
    script = package_files("dastlib").joinpath("oob_shared.py").read_text(encoding="utf-8")
    return shlex.join(["python3", "-c", script, action, settings["root"], owner, public, upload])


def stage(runs_dir, run_id, job_id, *, file_path, name="", server="", transport=None, runner=None, shared=False):
    """Stage one file under the job-owned relay prefix and return its URL."""
    settings = _stage_settings(transport)
    _safe_segment(run_id, "run id")
    _safe_segment(job_id, "job id")
    zone = str(server or "").strip().lower()
    if not zone:
        raise OobError("no callback zone: the staged file would have no URL to be fetched at")
    source = os.path.abspath(os.path.expanduser(str(file_path or "")))
    if not os.path.isfile(source):
        raise OobError(f"nothing to stage: {file_path!r} is not a file on this host")
    served_as = _safe_segment(name or os.path.basename(source), "staged name")
    if shared:
        # Named by the relay's LDAP entry rather than by this run, so a second run staging the same
        # name replaces it. Only a generic artifact belongs here — the class a JNDI reference points
        # at carries no target and no run.
        prefix = "/".join([settings["root"].rstrip("/"), STAGE_SHARED_PREFIX])
        url_path = f"{STAGE_URL_SEGMENT}/{STAGE_SHARED_PREFIX}/{served_as}"
    else:
        prefix = _remote_prefix(settings, run_id, job_id)
        url_path = (
            f"{STAGE_URL_SEGMENT}/{_safe_segment(run_id, 'run id')}/{_safe_segment(job_id, 'job id')}/{served_as}"
        )
    target = f"{settings['user']}@{settings['host']}"
    send = runner or _run_transport
    send(
        ["ssh", *_ssh_base(settings), target, shlex.join(["mkdir", "-p", "--", prefix])],
        "creating this job's staging directory",
    )
    owner = _shared_owner(settings, run_id, job_id, served_as) if shared else ""
    upload = f"{owner}.{uuid.uuid4().hex}.upload" if shared else f"{prefix}/{served_as}"
    if shared:
        send(
            ["ssh", *_ssh_base(settings), target, shlex.join(["mkdir", "-p", "--", str(PurePosixPath(owner).parent)])],
            "creating the shared file owner's directory",
        )
    send(["scp", *_ssh_base(settings), "--", source, f"{target}:{upload}"], f"staging {served_as}")
    if shared:
        send(
            [
                "ssh",
                *_ssh_base(settings),
                target,
                _shared_command(SharedAction.STAGE.value, settings, owner, f"{prefix}/{served_as}", upload),
            ],
            "publishing the shared file",
        )
    url = f"https://{zone}/{quote(url_path, safe='/')}"
    record = kernel_mod.jload(staged_file(runs_dir, run_id, job_id), default=False)
    files = list(record.get("files") or []) if isinstance(record, dict) else []
    digest = oob_shared_mod.digest(Path(source))
    files = [row for row in files if row.get("url") != url]
    files.append(
        {
            "name": served_as,
            "url": url,
            "sha256": digest,
            "shared_owner": owner,
            "remote_path": f"{prefix}/{served_as}",
            "at": kernel_mod.now_iso(),
        }
    )
    kernel_mod.jdump(staged_file(runs_dir, run_id, job_id), {"files": files})
    return url


#: The peer in one of socat's accepted-connection lines. socat offers no structured output, so the
#: address is read out of its own message; `journalctl -o json` supplies the timestamp and the unit
#: around it, so only this one field is matched rather than the whole record.
_SOCAT_PEER = re.compile(
    r"accepting connection from AF=\d+ (?P<peer>[0-9a-fA-F:.]+):(?P<peer_port>\d+) "
    r"on AF=\d+ (?P<local>[0-9a-fA-F:.]+):(?P<port>\d+)"
)


def listener_connections(*, transport=None, runner=None, unit="", since="", until=""):
    """Return time-bounded listener rows; callers attribute the unfiltered peer addresses."""
    settings = _stage_settings(transport)
    name = str(unit or "").strip()
    if not name:
        raise OobError(
            "this organisation runs no raw listener, so a payload whose only observable is a "
            "connection is an inconclusive lead naming that listener"
        )
    target = f"{settings['user']}@{settings['host']}"
    send = runner or _run_transport
    start, end = _relay_capture_window(settings, send, since, until)
    argv = ["journalctl", "-u", name, "-o", "json", "--no-pager", "--since", start, "--until", end]
    # Quoted as ONE remote word each: ssh joins its arguments and the login shell splits them again, so
    # a value holding a space (`--since "-24 hours"`, a unit glob) would arrive as two arguments.
    remote = " ".join(shlex.quote(part) for part in argv)
    out = send(["ssh", *_ssh_base(settings), target, remote], "reading the raw listener's records")
    rows, unreadable = [], 0
    for line in str(out or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            # Counted rather than dropped: a record this cannot read is still a connection that
            # happened, and losing it silently is the false negative this module exists to remove.
            unreadable += 1
            continue
        if not isinstance(entry, dict):
            unreadable += 1
            continue
        found = _SOCAT_PEER.search(str(entry.get("MESSAGE") or ""))
        if not found:
            continue
        rows.append(
            {
                "at": entry.get("__REALTIME_TIMESTAMP", ""),
                "unit": entry.get("_SYSTEMD_UNIT", ""),
                "port": found.group("port"),
                "peer": found.group("peer"),
                "peer_port": found.group("peer_port"),
            }
        )
    return Interactions(tuple(rows), unreadable)


def _capture_window(since, until):
    """UTC bounds from the job claim and the caller's observation time; never a host-wide fallback."""
    try:
        start = datetime.fromisoformat(str(since))
        end = datetime.fromisoformat(str(until))
        if start.tzinfo is None or end.tzinfo is None or end < start:
            raise ValueError
    except ValueError:
        raise OobError("capture reads require a valid timezone-aware job time window") from None
    return tuple(value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC") for value in (start, end))


def _relay_capture_window(settings, send, since, until):
    """Translate controller bounds to relay time, including clock-sample transit uncertainty."""
    _capture_window(since, until)
    before = time.time()
    observed = send(
        ["ssh", *_ssh_base(settings), f"{settings['user']}@{settings['host']}", "date -u +%s.%N"],
        "reading the relay clock",
    )
    after = time.time()
    try:
        relay = float(observed.strip())
        start = datetime.fromisoformat(str(since)) + timedelta(seconds=relay - after)
        end = datetime.fromisoformat(str(until)) + timedelta(seconds=relay - before)
        # Journald and SQLite bounds use whole seconds; round outwards, never discard an edge row.
        if end.microsecond:
            end += timedelta(seconds=1)
        return _capture_window(start.isoformat(), end.isoformat())
    except (ValueError, OverflowError) as error:
        raise OobError("cannot translate the job window to the relay clock") from error


_NTLM_METADATA_QUERY = """import json, pathlib, sqlite3, sys
path = pathlib.Path(sys.argv[1]).parent / "Responder.db"
with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as db:
    rows = db.execute("SELECT timestamp, client, user FROM responder "
                      "WHERE module = 'SMB' AND type = 'NTLMv2-SSP' "
                      "AND timestamp >= ? AND timestamp <= ? ORDER BY timestamp",
                      (sys.argv[2].removesuffix(" UTC"), sys.argv[3].removesuffix(" UTC")))
    for at, peer, user in rows:
        print(json.dumps({"at": at + "Z", "peer": peer, "user": user}))
"""


def ntlm_hashes(*, transport=None, runner=None, logs_dir="", since="", until=""):
    """Return bounded NTLM metadata only; captured hashes never cross SSH."""
    settings = _stage_settings(transport)
    path = str(logs_dir or "").strip()
    if not path:
        raise OobError(
            "this organisation runs no NTLM endpoint, so a UNC-path payload can prove a connection "
            "but not which account authenticated"
        )
    target = f"{settings['user']}@{settings['host']}"
    send = runner or _run_transport
    start, end = _relay_capture_window(settings, send, since, until)
    remote = shlex.join(["python3", "-c", _NTLM_METADATA_QUERY, path, start, end])
    out = send(["ssh", *_ssh_base(settings), target, remote], "reading the NTLM endpoint's captures")
    rows = []
    for line in str(out or "").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            rows.append({key: row[key] for key in ("at", "peer", "user")})
        except (ValueError, KeyError, TypeError):
            raise OobError("NTLM metadata returned an unreadable row; no negative can be inferred") from None
    return tuple(rows)


def unstage_run(runs_dir, run_id, *, transport=None, runner=None):
    """Remove ledger-owned files, releasing shared files only after their last owner leaves."""
    settings = _stage_settings(transport)
    root = settings["root"].rstrip("/")
    _safe_segment(run_id, "run id")
    target = f"{settings['user']}@{settings['host']}"
    send = runner or _run_transport
    pattern = run_folder.artifact_file(runs_dir, run_id, ARTIFACT_DIR, "*", "staged.json")
    remaining = []
    for record_path in sorted(glob.glob(pattern)):
        record = kernel_mod.jload(record_path, {})
        job_id = _safe_segment(os.path.basename(os.path.dirname(record_path)), "job id")
        for row in record.get("files", []) if isinstance(record, dict) else []:
            name = _safe_segment(row.get("name"), "staged name")
            parts = PurePosixPath(unquote(urlsplit(row.get("url", "")).path)).parts
            shared = parts == ("/", STAGE_URL_SEGMENT, STAGE_SHARED_PREFIX, name)
            if not shared and parts != ("/", STAGE_URL_SEGMENT, run_id, job_id, name):
                raise OobError("staging ledger URL does not belong to this run/job")
            prefix = f"{root}/{STAGE_SHARED_PREFIX}" if shared else _remote_prefix(settings, run_id, job_id)
            remote_path = f"{prefix}/{name}"
            digest = str(row.get("sha256") or "")
            if shared:
                owner = _shared_owner(settings, run_id, job_id, name)
                if row.get("shared_owner") != owner:
                    remaining.append(f"{remote_path}: legacy shared file has no ownership link; preserved")
                    continue
                result = send(
                    [
                        "ssh", *_ssh_base(settings), target,
                        _shared_command(SharedAction.RELEASE.value, settings, owner, remote_path),
                    ],
                    "releasing this job's shared file",
                )
                if result.strip():
                    remaining.append(result.strip())
                continue
            script = """import hashlib, pathlib, sys
p = pathlib.Path(sys.argv[1])
if p.is_symlink():
    raise SystemExit("refusing staged symlink")
if p.exists():
    with p.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    if sys.argv[2] and digest != sys.argv[2]:
        print(str(p) + ": content replaced; preserved")
    else:
        p.unlink()
"""
            result = send(
                ["ssh", *_ssh_base(settings), target, shlex.join(["python3", "-c", script, remote_path, digest])],
                "removing this run's staged file",
            )
            if result.strip():
                remaining.append(result.strip())
    return "\n".join(remaining)


def _discard_client_capture(runs_dir, run_id, job_id):
    """Remove raw client captures after their redacted content has been merged."""
    for path in (
        _client_output_file(runs_dir, run_id, job_id),
        _client_log_file(runs_dir, run_id, job_id),
        _client_payload_file(runs_dir, run_id, job_id),
    ):
        try:
            os.unlink(path)
        except OSError:
            pass


def _run_client(runs_dir, run_id, job_id, *, seconds, server="", token="", stop_when=None, popen=None):
    """Run the explicitly configured client for a bounded time and preserve its resumable session."""
    popen = popen or subprocess.Popen
    os.makedirs(channel_dir(runs_dir, run_id, job_id), exist_ok=True)
    log_path = _client_log_file(runs_dir, run_id, job_id)
    output_path = _client_output_file(runs_dir, run_id, job_id)
    payload_path = _client_payload_file(runs_dir, run_id, job_id)
    # Truncated per invocation, which is safe precisely because the directory belongs to one job: the merge
    # below reads this file as "what THIS run of the client saw", and only this job's polls write here.
    for path in (output_path, payload_path):
        with open(path, "w", encoding="utf-8"):
            pass
    argv = [
        "interactsh-client",
        "-sf",
        session_file(runs_dir, run_id, job_id),
        "-json",
        "-o",
        output_path,
        "-payload-store",
        "-payload-store-file",
        payload_path,
        "-disable-update-check",
    ]
    if server:
        argv += ["-server", server]
    # A self-hosted server refuses an unauthenticated registration, so without this the channel is
    # `unavailable` for every job, and the plan settles every blind row before a job is minted.
    if token:
        argv += ["-token", token]
    with open(log_path, "w", encoding="utf-8") as log_handle:
        process = popen(argv, stdout=log_handle, stderr=subprocess.STDOUT, text=True)
    try:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if process.poll() is not None:
                break
            if stop_when and stop_when():
                break
            time.sleep(1)
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
            try:
                process.wait(timeout=SHUTDOWN_GRACE_SECONDS)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=SHUTDOWN_GRACE_SECONDS)
    return kernel_mod.read_text(log_path)


def _registered_domain(runs_dir, run_id, job_id, *, server=""):
    """Return the payload-store domain only when it belongs to the requested server zone."""
    value = kernel_mod.read_text(_client_payload_file(runs_dir, run_id, job_id)).strip()
    if value.count(".") < 2 or any(character not in _DOMAIN_CHARACTERS for character in value):
        return ""
    if server and not value.endswith("." + server.strip().lower()):
        return ""
    return value


def bind(runs_dir, run_id, job_id, *, server="", token="", redactor=None, popen=None):
    """Idempotently register and record a job channel, redacting any retained failure reason."""
    existing = read_channel(runs_dir, run_id, job_id)
    if existing.usable:
        return existing
    try:
        log = _run_client(
            runs_dir,
            run_id,
            job_id,
            seconds=BIND_TIMEOUT_SECONDS,
            server=server,
            token=token,
            stop_when=lambda: bool(_registered_domain(runs_dir, run_id, job_id, server=server)),
            popen=popen,
        )
    except OSError as error:
        channel = Channel(
            "", "", kernel_mod.now_iso(), ChannelStatus.UNAVAILABLE,
            f"interactsh-client could not be started: {error}",
        )
    else:
        domain = _registered_domain(runs_dir, run_id, job_id, server=server)
        if domain:
            channel = Channel(
                domain,
                domain.split(".")[0][:20],
                kernel_mod.now_iso(),
                ChannelStatus.BOUND,
                f"registered against {domain.split('.', 1)[1]}",
            )
        else:
            reason = kernel_mod.one_line(log, 300) or "the client printed no payload domain"
            if redactor:
                reason = redactor(reason)
            channel = Channel("", "", kernel_mod.now_iso(), ChannelStatus.UNAVAILABLE, reason)
    kernel_mod.jdump(channel_file(runs_dir, run_id, job_id), channel.to_dict())
    # The registration log is the client's own output; `channel.detail` already carries the one line
    # worth keeping from it, redacted above.
    _discard_client_capture(runs_dir, run_id, job_id)
    return channel


def probe(runs_dir, run_id, *, server="", token="", redactor=None, popen=None):
    """Record the run-level Phase-0 callback-channel diagnostic."""
    return bind(runs_dir, run_id, PROBE_JOB_ID, server=server, token=token, redactor=redactor, popen=popen)


def read_channel(runs_dir, run_id, job_id):
    """This job's channel, or an `unbound` one — never an exception for a job that has none."""
    # An explicit sentinel, because `jload`'s own default for a missing file is `{}` — which is a dict, so
    # an `isinstance` test would read "no file" as "a channel record with every field empty" and answer with
    # a blank reason where the caller needs one.
    stored = kernel_mod.jload(channel_file(runs_dir, run_id, job_id), default=False)
    if not isinstance(stored, dict) or not stored:
        return Channel("", "", "", ChannelStatus.UNBOUND, "no channel has been registered for this job")
    try:
        status = ChannelStatus(stored.get("status") or ChannelStatus.UNBOUND)
    except ValueError:
        # A status no writer here stores registers no usable channel, so the job's channel is bound anew.
        status = ChannelStatus.UNBOUND
    return Channel(
        domain=str(stored.get("domain") or ""),
        correlation_id=str(stored.get("correlation_id") or ""),
        bound_at=str(stored.get("bound_at") or ""),
        status=status,
        detail=str(stored.get("detail") or ""),
    )


def host(runs_dir, run_id, job_id):
    """Return the single-label callback host covered by the relay certificate."""
    channel = read_channel(runs_dir, run_id, job_id)
    if not channel.usable:
        raise OobError(f"the callback channel is {channel.status}: {channel.detail}")
    return channel.domain


def run_has_no_channel(runs_dir, run_id) -> bool:
    """Return whether the run-level probe explicitly recorded an unavailable channel."""
    return read_channel(runs_dir, run_id, PROBE_JOB_ID).status == ChannelStatus.UNAVAILABLE


def callback_for(runs_dir, run_id, job_id, *, server="", token="", redactor=None, popen=None):
    """Return job callback facts, reusing a run-level unavailable result without retrying."""
    probed = read_channel(runs_dir, run_id, PROBE_JOB_ID)
    if run_has_no_channel(runs_dir, run_id):
        channel = Channel(
            "", "", probed.bound_at, ChannelStatus.UNAVAILABLE,
            f"this run's channel probe could not register: {probed.detail}",
        )
        kernel_mod.jdump(channel_file(runs_dir, run_id, job_id), channel.to_dict())
    else:
        channel = bind(runs_dir, run_id, job_id, server=server, token=token, redactor=redactor, popen=popen)
    return callback_packet(
        run_id, job_id, status=channel.status, detail=channel.detail,
        host_name=host(runs_dir, run_id, job_id) if channel.usable else "",
    )


def callback_packet(run_id, job_id, *, status, detail, host_name=""):
    """The callback facts a job's packet carries: the channel's state, why, how to poll it, and its host."""
    return {
        "status": status,
        "detail": detail,
        "poll_command": f"dast oob poll {run_id} --job {job_id}",
        "host": host_name,
    }


def _read_jsonl(path):
    """Every JSON object in a JSONL file, and how many of its non-empty lines could not be read."""
    rows, unreadable = [], 0
    try:
        for row, _line in kernel_mod.jsonl_rows(path):
            if row is None:
                unreadable += 1
            else:
                rows.append(row)
    except OSError:
        return [], 0
    return rows, unreadable


def _identity(row):
    """Identify interactions without the body, whose stored form is redacted."""
    return (
        str(row.get("unique-id") or ""),
        str(row.get("full-id") or ""),
        str(row.get("protocol") or ""),
        str(row.get("timestamp") or ""),
    )


def poll(runs_dir, run_id, job_id, *, seconds=POLL_SECONDS, server="", token="", redactor=None, popen=None):
    """Merge new interactions after redaction; callers must attribute public-channel rows."""
    channel = read_channel(runs_dir, run_id, job_id)
    if not channel.usable:
        raise OobError(f"the callback channel is {channel.status}: {channel.detail}")
    try:
        _run_client(runs_dir, run_id, job_id, seconds=seconds, server=server, token=token, popen=popen)
    except OSError as error:
        raise OobError(f"interactsh-client could not be started: {error}") from error
    fresh, unreadable = _read_jsonl(_client_output_file(runs_dir, run_id, job_id))
    stored, stored_unreadable = _read_jsonl(interactions_file(runs_dir, run_id, job_id))
    known = {_identity(row) for row in stored}
    added = [row for row in fresh if _identity(row) not in known]
    if added:
        text = "".join(json.dumps(row, sort_keys=True) + "\n" for row in added)
        if redactor:
            text = redactor(text)
        with open(interactions_file(runs_dir, run_id, job_id), "a", encoding="utf-8") as handle:
            handle.write(text)
    _discard_client_capture(runs_dir, run_id, job_id)
    rows, _ = _read_jsonl(interactions_file(runs_dir, run_id, job_id))
    return Interactions(rows=tuple(rows), unreadable=unreadable + stored_unreadable)
