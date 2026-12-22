"""Command-line adapter for the deployed host runner."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from dastlib import org_config as org_config_mod


class RunnerCommand(StrEnum):
    """The host runner's subcommands; the parser declares one subparser per member."""

    SERVE = "serve"
    DRIVE = "drive"
    CHECK_IN_FLIGHT = "check-in-flight"


@dataclass(frozen=True)
class RunnerCliServices:
    runs_in_flight: Callable[[str, str], list[str]]
    resolve_settings: Callable[[dict[str, str]], Any]
    configure_observability: Callable[..., None]
    resolve_scan_cli: Callable[[str], str]
    drive_attended: Callable[..., int]
    serve: Callable[..., int]
    scan_cli_unavailable: type[Exception]
    drive_refusals: tuple[type[Exception], ...]


def main(
    argv: list[str] | None,
    *,
    services: RunnerCliServices,
    description: str,
    default_poll_seconds: int,
    default_stop_grace_seconds: int,
) -> int:
    """Parse the host-runner CLI and invoke its selected composition service."""
    parser = argparse.ArgumentParser(description=description)
    commands = parser.add_subparsers(dest="command", required=True)
    _configure_serve(
        commands,
        default_poll_seconds=default_poll_seconds,
        default_stop_grace_seconds=default_stop_grace_seconds,
    )
    _configure_drive(
        commands,
        default_poll_seconds=default_poll_seconds,
        default_stop_grace_seconds=default_stop_grace_seconds,
    )
    check_parser = commands.add_parser(RunnerCommand.CHECK_IN_FLIGHT, help="name active runs and start nothing")
    _add_locations(check_parser)
    args = parser.parse_args(argv)
    # Every subcommand's run tree comes from these, so the release probe reads the tree the runner serves.
    env = {
        **os.environ,
        "DAST_PROJ": args.project_root,
        "DAST_HIST": os.path.dirname(os.path.abspath(args.runs_root)),
    }
    env.setdefault("DAST_LOG_TARGET", "stream")
    os.environ.update(env)
    if args.command == RunnerCommand.CHECK_IN_FLIGHT:
        return _check_in_flight(args, services.runs_in_flight)

    try:
        org_config_mod.require_org_config(args.project_root, env)
    except org_config_mod.OrgConfigUnreadable as error:
        logging.getLogger("dast-runner").error("Refusing to serve: %s", error)
        return 78
    settings = services.resolve_settings(env)
    services.configure_observability(
        service="dast-runner",
        env=env,
        layout=settings.layout,
        org=settings.org,
    )
    try:
        scan_cli = services.resolve_scan_cli(args.scan_cli)
    except services.scan_cli_unavailable as error:
        logging.getLogger("dast-runner").error("Refusing to serve: %s", error)
        return 78
    if args.command == RunnerCommand.DRIVE:
        return _drive(args, scan_cli, settings, services)

    logging.getLogger("dast-runner").info(
        "Watching %s with scan CLI %s (started %s)",
        args.runs_root,
        scan_cli,
        datetime.now(tz=UTC).isoformat(),
    )
    services.serve(
        runs_root=args.runs_root,
        project_root=args.project_root,
        scan_cli=scan_cli,
        poll_seconds=args.poll_seconds,
        grace_seconds=args.stop_grace_seconds,
        iterations=1 if args.once else None,
    )
    return 0


def _add_locations(command):
    command.add_argument("--runs-root", required=True)
    command.add_argument("--project-root", required=True)


def _add_runtime_options(command, default_poll_seconds, default_stop_grace_seconds):
    command.add_argument("--poll-seconds", type=int, default=default_poll_seconds)
    command.add_argument(
        "--stop-grace-seconds",
        type=int,
        default=int(os.environ.get("DAST_STOP_GRACE_SECONDS", default_stop_grace_seconds)),
    )
    command.add_argument(
        "--scan-cli",
        default="",
        help="absolute path to the scan CLI; discovered on PATH when omitted",
    )


def _configure_serve(commands, *, default_poll_seconds, default_stop_grace_seconds):
    parser = commands.add_parser(RunnerCommand.SERVE, help="watch the gateway spool")
    _add_locations(parser)
    _add_runtime_options(parser, default_poll_seconds, default_stop_grace_seconds)
    parser.add_argument("--once", action="store_true", help="make a single pass and exit")


def _configure_drive(commands, *, default_poll_seconds, default_stop_grace_seconds):
    parser = commands.add_parser(
        RunnerCommand.DRIVE, help="drive one existing attended run to its next gate or terminal state"
    )
    parser.add_argument("run_id")
    _add_locations(parser)
    _add_runtime_options(parser, default_poll_seconds, default_stop_grace_seconds)


def _check_in_flight(args, runs_in_flight):
    try:
        live = runs_in_flight(args.runs_root, args.project_root)
    except OSError as error:
        print(f"cannot read the spool at {args.runs_root}: {error}", file=sys.stderr)
        return 2
    for run_id in live:
        print(run_id)
    return 1 if live else 0


def _drive(args, scan_cli, settings, services):
    try:
        return services.drive_attended(
            runs_dir=args.runs_root,
            project_root=args.project_root,
            run_id=args.run_id,
            scan_cli=scan_cli,
            database_path=settings.layout.database_path,
            poll_seconds=args.poll_seconds,
            grace_seconds=args.stop_grace_seconds,
        )
    except services.drive_refusals as error:
        logging.getLogger("dast-runner").error("Refusing to drive attended run %s: %s", args.run_id, error)
        return 4
