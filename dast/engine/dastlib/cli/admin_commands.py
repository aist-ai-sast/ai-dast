"""Administrative CLI parser and runtime adapters."""

from __future__ import annotations

import dataclasses
import json
import sys
from collections.abc import Callable

from dastlib import aist_export as aist_export_mod
from dastlib.cli import commands as cli_commands
from dastlib.domain.triage_models import StatusKind
from dastlib.gateway import commands as integrator_commands_mod, supervisor as gateway_supervisor_mod
from dastlib.run import check_library as check_library_mod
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


def _subparsers_from(parser, actions, *, dest, arguments):
    """One subparser per member of `actions`, in declaration order, each given its `arguments` entry."""
    commands = parser.add_subparsers(dest=dest, required=True)
    for action in actions:
        child = commands.add_parser(action)
        if action in arguments:
            arguments[action](child)


def _status_add_arguments(parser):
    parser.add_argument("label")
    parser.add_argument("--color", default="#0d7f8f")
    parser.add_argument("--open", action="store_true")
    parser.add_argument("--kind", default=StatusKind.PLAIN.value, choices=[kind.value for kind in StatusKind])


def _list_arguments(parser):
    parser.add_argument("--status", default="")
    parser.add_argument("--program", default="")


def _finding_change_arguments(flag):
    """A change to one finding: its id, the value `flag` carries, and a note."""

    def configure(parser):
        parser.add_argument("fid")
        parser.add_argument(flag, required=True)
        parser.add_argument("--note", default="")

    return configure


def _positional(name):
    def configure(parser):
        parser.add_argument(name)

    return configure


_TRIAGE_ARGUMENTS = {
    triage_commands_mod.TriageAction.STATUS_ADD: _status_add_arguments,
    triage_commands_mod.TriageAction.LIST: _list_arguments,
    triage_commands_mod.TriageAction.SHOW: _positional("key"),
    triage_commands_mod.TriageAction.SET: _finding_change_arguments("--status"),
    triage_commands_mod.TriageAction.LINK: _finding_change_arguments("--jira"),
    triage_commands_mod.TriageAction.DUP: _finding_change_arguments("--of"),
    triage_commands_mod.TriageAction.USERADD: _positional("name"),
    triage_commands_mod.TriageAction.USERDEL: _positional("name"),
}


def configure_triage(parser):
    _subparsers_from(parser, triage_commands_mod.TriageAction, dest="taction", arguments=_TRIAGE_ARGUMENTS)


def run_triage(args, runtime, *, reindex: Callable):
    return triage_commands_mod.cmd_triage(
        args,
        layout=runtime.layout,
        history_db=runtime.history_db(),
        load_spec=runtime.load_spec,
        reindex=reindex,
    )


def _register_arguments(parser):
    from dastlib.gateway.integrators import INTEGRATION_CAPABILITIES

    parser.add_argument("--name", required=True)
    parser.add_argument(
        "--cidr", required=True, help="comma-separated CIDR allowlist, e.g. the AIST VPN egress subnet"
    )
    parser.add_argument("--targets", required=True, help="comma-separated allowed target names")
    parser.add_argument("--policy", required=True, help="YAML file with a top-level autonomous_policy: mapping")
    parser.add_argument("--expires-at", dest="expires_at", default="", help="ISO8601 UTC expiry, empty = never")
    parser.add_argument("--capability", action="append", choices=INTEGRATION_CAPABILITIES, default=[])


def _update_arguments(parser):
    from dastlib.gateway.integrators import INTEGRATION_CAPABILITIES

    parser.add_argument("public_id")
    parser.add_argument("--cidr", default="")
    parser.add_argument(
        "--targets", default=None, help="replace target access; empty string revokes all current targets",
    )
    parser.add_argument("--policy", default="")
    parser.add_argument("--expires-at", dest="expires_at", default=None)
    parser.add_argument("--capability", action="append", choices=INTEGRATION_CAPABILITIES, default=None)
    parser.add_argument("--clear-capabilities", action="store_true")


_INTEGRATOR_ARGUMENTS = {
    integrator_commands_mod.IntegratorAction.REGISTER: _register_arguments,
    integrator_commands_mod.IntegratorAction.SHOW_POLICY: _positional("public_id"),
    integrator_commands_mod.IntegratorAction.UPDATE: _update_arguments,
    integrator_commands_mod.IntegratorAction.ROTATE: _positional("public_id"),
    integrator_commands_mod.IntegratorAction.REVOKE: _positional("public_id"),
}


def configure_integrator(parser):
    _subparsers_from(
        parser, integrator_commands_mod.IntegratorAction, dest="iaction", arguments=_INTEGRATOR_ARGUMENTS
    )


def run_integrator(args, runtime):
    return integrator_commands_mod.cmd_integrator(args, history_db=runtime.history_db(), now=runtime.now)


def run_request_stop(args, runtime):
    return gateway_supervisor_mod.cmd_request_stop(args, runs_dir=runtime.layout.runs_dir)


def configure_check_library(parser):
    parser.add_argument("--adopt", action="store_true",
                        help="move this instance's checks to the library's latest version; only while no session runs")


def run_check_library(args, runtime):
    """Prove the shared checks can be read and published, or take their latest version.

    Exits 1 when the library cannot answer. A version held back is an answer: the instance keeps the one it has.
    """
    try:
        library = check_library_mod.of_instance(runtime.layout)
        answer = {"shared": library is not None}
        if library is not None and args.adopt:
            answer |= dataclasses.asdict(library.adopt(runtime.unfit_checks))
        elif library is not None:
            library.rehearse()
    except (check_library_mod.LibraryUnavailable, ValueError) as error:
        print(f"check-library: {error}", file=sys.stderr)
        return 1
    print(json.dumps(answer, sort_keys=True))
    return 0


def configure_export_findings(parser):
    parser.add_argument("run_id")
    parser.add_argument("--format", required=True, choices=[value.value for value in aist_export_mod.ExportFormat])


def run_export_findings(args, runtime):
    return aist_export_mod.cmd_export_findings(args, settings=runtime.settings)


def run_report_format(args, runtime):
    return aist_export_mod.cmd_report_format(args, settings=runtime.settings)
