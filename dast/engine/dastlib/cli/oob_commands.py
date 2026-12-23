"""CLI adapter for the run-scoped out-of-band callback channel."""

from __future__ import annotations

import json
import os
import sys
from enum import StrEnum

from dastlib import (
    kernel as kernel_mod,
    oob as oob_mod,
    org_config as org_config_mod,
    secret_scrub as secret_scrub_mod,
)
from dastlib.cli.asking_job import asking_job, asking_run
from dastlib.workflow import store as workflow_store_mod


class OobAction(StrEnum):
    """The `dast oob` actions, in the order the parser offers them."""

    BIND = "bind"
    HOST = "host"
    POLL = "poll"
    STATUS = "status"
    STAGE = "stage"
    UNSTAGE = "unstage"
    CONNECTIONS = "connections"
    HASHES = "hashes"


#: The actions read from the relay's own capture rather than from the job's callback channel.
_CAPTURE_ACTIONS = frozenset((OobAction.HASHES, OobAction.CONNECTIONS))


#: The actions that must name their run: `bind` registers a job's channel, `unstage` removes every file the
#: run staged, including those another job still waits for.
_RUN_NAMING_ACTIONS = frozenset((OobAction.BIND, OobAction.UNSTAGE))


def configure_oob(parser):
    parser.add_argument(
        "action",
        choices=[action.value for action in OobAction],
        help=(
            "poll: what arrived on this job's channel — the action a check runs. host: that job's "
            "callback host. bind: register it (the packet build does this already). status: whether "
            "it is usable. stage: put a file the TARGET must fetch and parse in the relay's document "
            "root and print its URL. unstage: remove this run's staged files. connections: what the "
            "raw TCP peer recorded — a reverse shell, a chosen-port scheme probe, a JNDI referral "
            "fetch; match the `peer` against this run's target."
        ),
    )
    parser.add_argument(
        "--file",
        default="",
        help="stage: the local file to serve — an external DTD, a jwks.json, a JAR, an attacker page",
    )
    parser.add_argument(
        "--as",
        dest="served_as",
        default="",
        help="stage: the name to serve it under; defaults to the file's own basename",
    )
    parser.add_argument(
        "--shared",
        action="store_true",
        help=(
            "stage: put it in the relay's fixed JNDI codebase instead of this run's prefix — for "
            "the class a JNDI reference points at, which no run-scoped path can serve"
        ),
    )
    parser.add_argument(
        "run_id", nargs="?", default="", help="the run; a check leaves it out, and its own run answers")
    parser.add_argument(
        "--job",
        default="",
        help="the check job whose channel this is, one channel per job; a check leaves it out, and the job now "
        "working the target answers",
    )
    parser.add_argument(
        "--seconds",
        type=int,
        default=oob_mod.POLL_SECONDS,
        help="how long `poll` listens before answering",
    )


def run_oob(
    args,
    runtime,
    *,
    workflow_store,
    oob_settings,
    capture,
    print_found,
):
    """Return 3 for no interaction and 4 for an unusable callback channel."""
    runs_dir = runtime.layout.runs_dir
    if args.action in _RUN_NAMING_ACTIONS and not args.run_id:
        print(f"{args.action} must name its run", file=sys.stderr)
        return 4
    args.run_id = asking_run(args.run_id, runtime.layout)
    if not args.run_id:
        print("no run is armed, so there is no callback channel to answer for. Name the run.", file=sys.stderr)
        return 4
    if args.action == OobAction.UNSTAGE:
        return _unstage(args, runtime, workflow_store)
    args.job = asking_job(args.job, args.run_id, workflow_store(runtime))
    if not args.job:
        return 4
    try:
        oob_mod.validate_job(args.job)
    except oob_mod.OobError as error:
        print(str(error), file=sys.stderr)
        return 4
    if args.action in _CAPTURE_ACTIONS:
        return capture(args, runtime)
    redactor = secret_scrub_mod.project_redactor(runtime.layout.project_root, runtime.layout.database_path)
    server, token = oob_settings(runtime)
    try:
        oob_mod.record_reach(runs_dir, args.run_id, args.job, args.action)
        return _perform_channel_action(
            args,
            runtime,
            server=server,
            token=token,
            redactor=redactor,
            print_found=print_found,
        )
    except (oob_mod.OobError, org_config_mod.StageTransportInvalid) as error:
        oob_mod.record_reach(runs_dir, args.run_id, args.job, args.action, refused=True)
        print(str(error), file=sys.stderr)
        return 4


def _unstage(args, runtime, workflow_store):
    runs_dir = runtime.layout.runs_dir
    try:
        jobs = workflow_store(runtime).ledger(args.run_id).jobs
        for job in jobs:
            if os.path.isfile(oob_mod.staged_file(runs_dir, args.run_id, job.job_id)):
                oob_mod.record_reach(runs_dir, args.run_id, job.job_id, args.action)
        org = org_config_mod.load_org_config(runtime.layout.project_root)
        remaining = oob_mod.unstage_run(
            runs_dir,
            args.run_id,
            transport=org_config_mod.stage_transport(org, org.get("creds_path")),
        ).strip()
    except (
        oob_mod.OobError,
        org_config_mod.StageTransportInvalid,
        workflow_store_mod.WorkflowRunNotFound,
    ) as error:
        print(str(error), file=sys.stderr)
        return 4
    print(f"unremoved staged files: {remaining or '(none)'}")
    return 4 if remaining else None


def _perform_channel_action(args, runtime, *, server, token, redactor, print_found):
    runs_dir = runtime.layout.runs_dir
    if args.action == OobAction.STAGE:
        org = org_config_mod.load_org_config(runtime.layout.project_root)
        print(
            oob_mod.stage(
                runs_dir,
                args.run_id,
                args.job,
                file_path=args.file,
                name=args.served_as,
                server=server,
                shared=args.shared,
                transport=org_config_mod.stage_transport(org, org.get("creds_path")),
            )
        )
        return None
    if args.action == OobAction.BIND:
        channel = oob_mod.bind(
            runs_dir,
            args.run_id,
            args.job,
            server=server,
            token=token,
            redactor=redactor,
        )
    elif args.action == OobAction.STATUS:
        channel = oob_mod.read_channel(runs_dir, args.run_id, args.job)
    elif args.action == OobAction.HOST:
        print(oob_mod.host(runs_dir, args.run_id, args.job))
        return None
    else:
        found = oob_mod.poll(
            runs_dir,
            args.run_id,
            args.job,
            seconds=args.seconds,
            server=server,
            token=token,
            redactor=redactor,
        )
        return print_found(runs_dir, args.run_id, args.job, found)
    records = os.path.abspath(oob_mod.interactions_file(runs_dir, args.run_id, args.job))
    print(json.dumps({**channel.to_dict(), "records": records}, indent=2))
    return None if channel.usable else 4


def run_oob_capture(args, runtime, *, workflow_store):
    """Read connection metadata for the claimed job's observation window."""
    runs_dir = runtime.layout.runs_dir
    oob_mod.record_reach(runs_dir, args.run_id, args.job, args.action)
    try:
        job = next(
            (row for row in workflow_store(runtime).ledger(args.run_id).jobs if row.job_id == args.job),
            None,
        )
        if job is None or not job.claimed_at:
            raise oob_mod.OobError(f"run {args.run_id!r} has no claimed job {args.job!r}")
        end = kernel_mod.now_iso()
        org = org_config_mod.load_org_config(runtime.layout.project_root)
        transport = org_config_mod.stage_transport(org, org.get("creds_path"))
        found = _captured_rows(args.action, transport, since=job.claimed_at, until=end)
        for row in found.rows:
            print(json.dumps(row, sort_keys=True))
        print(
            f"{len(found.rows)} candidate {args.action} row(s) in the job window; attribute by "
            "peer, including independently observed target egress addresses",
            file=sys.stderr,
        )
        if found.unreadable:
            raise oob_mod.OobError(f"{found.unreadable} journal row(s) could not be parsed")
        return None if found.rows else 3
    except (
        oob_mod.OobError,
        org_config_mod.StageTransportInvalid,
        workflow_store_mod.WorkflowRunNotFound,
    ) as error:
        oob_mod.record_reach(runs_dir, args.run_id, args.job, args.action, refused=True)
        print(str(error), file=sys.stderr)
        return 4


def _captured_rows(action, transport, *, since, until):
    if action == OobAction.HASHES:
        return oob_mod.Interactions(
            oob_mod.ntlm_hashes(
                transport=transport,
                logs_dir=transport.get("ntlm_logs", ""),
                since=since,
                until=until,
            ),
            0,
        )
    return oob_mod.listener_connections(
        transport=transport,
        unit=transport.get("listener_unit", ""),
        since=since,
        until=until,
    )


def print_interactions(runs_dir, run_id, job_id, found):
    """Print citation fields while keeping full interaction bodies in the run artifact."""
    for row in found.rows:
        print(
            json.dumps(
                {
                    "protocol": row.get("protocol"),
                    "full-id": row.get("full-id"),
                    "remote-address": row.get("remote-address"),
                    "timestamp": row.get("timestamp"),
                }
            )
        )
    stored = os.path.abspath(oob_mod.interactions_file(runs_dir, run_id, job_id))
    print(
        f"{len(found.rows)} interaction(s), candidates including unrelated traffic; attribute by "
        f"full-id and peer, never this count; records in {stored}"
    )
    if found.unreadable:
        print(
            f"{found.unreadable} captured line(s) could not be parsed",
            file=sys.stderr,
        )
    return None if found.rows else 3
