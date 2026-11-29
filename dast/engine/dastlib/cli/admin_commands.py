"""Administrative CLI parser and runtime adapters."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable

from dastlib import aist_export as aist_export_mod
from dastlib.cli import commands as cli_commands
from dastlib.gateway import commands as integrator_commands_mod, supervisor as gateway_supervisor_mod
from dastlib.run import skill_updates as skill_updates_mod
from dastlib.triage import commands as triage_commands_mod


def configure_targets(parser):
    parser.add_argument("action", choices=list(cli_commands.TARGET_ACTIONS))
    parser.add_argument("name", nargs="?", default="", help="target name, or (skill-path) a bare skill name")
    parser.add_argument("--tier", default="", help="tier to resolve capabilities for (default: spec default_tier)")
    parser.add_argument("--component-type", default="", help="scaffold: component_type recorded in the skeleton")
    parser.add_argument("--product-family", default="", help="scaffold: product_family (default: target name)")
    parser.add_argument("--scenario", default="", help="scaffold: scenario_type (e.g. blackbox, network)")
    parser.add_argument(
        "--integration", action="store_true", help="scaffold: include catalog metadata; execution remains disabled"
    )
    parser.add_argument("--force", action="store_true", help="scaffold: overwrite an existing target.yaml")


def configure_triage(parser):
    commands = parser.add_subparsers(dest="taction", required=True)
    commands.add_parser("status-list")
    status_add = commands.add_parser("status-add")
    status_add.add_argument("label")
    status_add.add_argument("--color", default="#0d7f8f")
    status_add.add_argument("--open", action="store_true")
    status_add.add_argument("--kind", default="plain", choices=["plain", "jira", "duplicate"])
    listing = commands.add_parser("list")
    listing.add_argument("--status", default="")
    listing.add_argument("--program", default="")
    show = commands.add_parser("show")
    show.add_argument("key")
    setting = commands.add_parser("set")
    setting.add_argument("fid")
    setting.add_argument("--status", required=True)
    setting.add_argument("--note", default="")
    link = commands.add_parser("link")
    link.add_argument("fid")
    link.add_argument("--jira", required=True)
    link.add_argument("--note", default="")
    duplicate = commands.add_parser("dup")
    duplicate.add_argument("fid")
    duplicate.add_argument("--of", required=True)
    duplicate.add_argument("--note", default="")
    commands.add_parser("export")
    commands.add_parser("import")
    commands.add_parser("refresh")
    commands.add_parser("board")
    useradd = commands.add_parser("useradd")
    useradd.add_argument("name")
    commands.add_parser("userlist")
    userdel = commands.add_parser("userdel")
    userdel.add_argument("name")


def run_triage(args, runtime, *, reindex: Callable):
    return triage_commands_mod.cmd_triage(
        args,
        layout=runtime.layout,
        history_db=runtime.history_db(),
        load_spec=runtime.load_spec,
        reindex=reindex,
    )


def configure_integrator(parser):
    from dastlib.gateway.integrators import INTEGRATION_CAPABILITIES

    commands = parser.add_subparsers(dest="iaction", required=True)
    register = commands.add_parser("register")
    register.add_argument("--name", required=True)
    register.add_argument(
        "--cidr", required=True, help="comma-separated CIDR allowlist, e.g. the AIST VPN egress subnet"
    )
    register.add_argument("--targets", required=True, help="comma-separated allowed target names")
    register.add_argument("--policy", required=True, help="YAML file with a top-level autonomous_policy: mapping")
    register.add_argument("--expires-at", dest="expires_at", default="", help="ISO8601 UTC expiry, empty = never")
    register.add_argument("--capability", action="append", choices=INTEGRATION_CAPABILITIES, default=[])
    commands.add_parser("list")
    show_policy = commands.add_parser("show-policy")
    show_policy.add_argument("public_id")
    update = commands.add_parser("update")
    update.add_argument("public_id")
    update.add_argument("--cidr", default="")
    update.add_argument(
        "--targets", default=None, help="replace target access; empty string revokes all current targets",
    )
    update.add_argument("--policy", default="")
    update.add_argument("--expires-at", dest="expires_at", default=None)
    update.add_argument("--capability", action="append", choices=INTEGRATION_CAPABILITIES, default=None)
    update.add_argument("--clear-capabilities", action="store_true")
    rotate = commands.add_parser("rotate")
    rotate.add_argument("public_id")
    revoke = commands.add_parser("revoke")
    revoke.add_argument("public_id")


def run_integrator(args, runtime):
    return integrator_commands_mod.cmd_integrator(args, history_db=runtime.history_db(), now=runtime.now)


def run_request_stop(args, runtime):
    return gateway_supervisor_mod.cmd_request_stop(args, runs_dir=runtime.layout.runs_dir)


def run_apply_skill_growth(args, runtime):
    """Land a run whose own Phase-9 stage preserved its growth instead of writing it.

    A reason the corpus may not be written is an answer rather than a fault, so it prints like any
    other result and exits non-zero: the operator asked for a landing and did not get one. A fault
    exits the same way for the same reason — nothing landed — and says which it was, because the two
    call for different work: a preserved landing waits on the tree, a fault waits on a fix.
    """
    try:
        result = skill_updates_mod.land(layout=runtime.layout, run_id=args.run_id)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as fault:
        print(f"skill growth could not be settled: {type(fault).__name__}: {fault}", file=sys.stderr)
        return 4
    print(json.dumps(result.to_dict(), sort_keys=True))
    return 4 if result.skipped_reason else 0


def configure_export_findings(parser):
    parser.add_argument("run_id")
    parser.add_argument("--format", required=True, choices=["generic-aist"])


def run_export_findings(args, runtime):
    return aist_export_mod.cmd_export_findings(args, settings=runtime.settings)


def run_report_format(args, runtime):
    return aist_export_mod.cmd_report_format(args, settings=runtime.settings)
