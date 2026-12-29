"""CLI adapters for run snapshots and durable history operations."""

from __future__ import annotations

from dastlib import change_intelligence as change_intelligence_mod
from dastlib.domain import host_scope as host_scope_mod
from dastlib.domain.policy import CONNECTION_MODES, ConnectionMode
from dastlib.domain.target_context_models import EnvRules
from dastlib.findings import decision_backfill as decision_backfill_mod
from dastlib.reporting import commands as report_commands_mod
from dastlib.run import snapshot_runtime as snapshot_runtime_mod
from dastlib.store import (
    history_runtime as history_runtime_mod,
    indexing as indexing_mod,
    sync_runtime as sync_runtime_mod,
)


def _configure_snapshot(parser):
    parser.add_argument("--stand", required=True)
    parser.add_argument("--type", default="auto")
    parser.add_argument("--hosts", type=host_scope_mod.named_hosts, default=())
    parser.add_argument("--connection", default=ConnectionMode.DIRECT.value, choices=CONNECTION_MODES)
    parser.add_argument("--findings", default="")
    parser.add_argument("--note", default="")
    parser.add_argument("--target", default="")
    parser.add_argument("--tier", default="")
    parser.add_argument("--env-rules", dest="env_rules", default="", choices=[rules.value for rules in EnvRules])
    parser.add_argument(
        "--run-id",
        dest="run_id",
        default="",
        help="record this run under an id the CALLER owns (a gateway-triggered run passes the id it "
        "was launched with, so the engine and the caller name one run the same way). Omitted: "
        "the id is derived from date, stand, type and target.",
    )


def _run_snapshot(args, runtime):
    return snapshot_runtime_mod.cmd_snapshot(
        args,
        settings=runtime.settings,
        history_db=runtime.history_db(),
        load_spec=runtime.load_spec,
        load_valid_spec=runtime.load_valid_spec,
    )


def _configure_assert_synced(parser):
    parser.add_argument("repo", help="logical repo name (from org.yaml repos: / target repos:)")
    parser.add_argument("ref", help="branch, tag or commit to synchronise the repo to and assert HEAD against")


def _configure_pin_source(parser):
    parser.add_argument("--target", required=True)
    parser.add_argument(
        "--host", default="",
        help="address, on the stand being read, of the asset the source_pin entry names (version-endpoint "
        "method); unused for branch-tip"
    )
    parser.add_argument(
        "--branch", default="", help="branch to pin for a branch-tip entry (default: the entry's branch, or main)"
    )
    parser.add_argument(
        "--repo",
        default="",
        help="which declared source_pin entry to resolve, by repository (default: the primary entry)",
    )
    parser.add_argument(
        "--token-file",
        dest="token_file",
        default="",
        help="JSON file with access_token (or raw token) for endpoints needing a bearer",
    )
    parser.add_argument(
        "--no-checkout",
        dest="no_checkout",
        action="store_true",
        help="resolve+print the commit but do not git checkout",
    )
    parser.add_argument(
        "--fetch", action="store_true", help="git fetch before checkout if the commit is missing locally"
    )


def _configure_resolve_stand(parser):
    parser.add_argument("--target", required=True)
    parser.add_argument("--ref", required=True, help="AIST trigger ref to match: a commit SHA, a branch, or a tag")
    parser.add_argument(
        "--type", default="GIT_BRANCH", help="trigger type: GIT_HASH | GIT_BRANCH | GIT_TAG (default GIT_BRANCH)"
    )
    parser.add_argument(
        "--repo", default="", help="trigger repository_key (defaults to the target's dynamic.commit_repo)"
    )
    parser.add_argument(
        "--token-file",
        dest="token_file",
        default="",
        help="JSON file with access_token (or raw token) for a bearer version endpoint",
    )


def _configure_subagent_canary(parser):
    parser.add_argument("run_id")
    parser.add_argument("--token", required=True)


def _configure_backfill_decisions(parser):
    parser.add_argument("run_id")
    parser.add_argument(
        "--from-reasoning",
        dest="from_reasoning",
        action="store_true",
        help="past-run cleanup: upgrade confirmed-vuln stubs to authored traces from the agent's recorded reasoning",
    )


def _run_backfill_decisions(args, runtime):
    return decision_backfill_mod.cmd_backfill_decisions(
        args,
        runs_dir=runtime.layout.runs_dir,
        reports_dir=runtime.layout.reports_dir,
        history_db=runtime.history_db(),
        load_spec=runtime.load_spec,
        workspace_dir=runtime.layout.operator_workspace_dir,
    )


# ---------------- the store's own commands ----------------


def _run_reindex(args, runtime):
    return indexing_mod.cmd_reindex(args, runs_dir=runtime.layout.runs_dir, history_db=runtime.history_db())


def _run_list(args, runtime):
    return history_runtime_mod.cmd_list(args, history_db=runtime.history_db())


def _run_changeset(args, runtime):
    return change_intelligence_mod.cmd_changeset(
        args,
        runs_dir=runtime.layout.runs_dir,
        project_root=runtime.layout.instance_root,
        repos=runtime.settings.repos,
        load_spec=runtime.load_spec,
    )


def _run_diff(args, runtime):
    return change_intelligence_mod.cmd_diff(
        args,
        runs_dir=runtime.layout.runs_dir,
        project_root=runtime.layout.instance_root,
        repos=runtime.settings.repos,
        load_spec=runtime.load_spec,
    )


def _configure_sync(parser):
    parser.add_argument(
        "--run",
        default="",
        help="run id to tag this snapshot with (default: the armed run named in .current_run)",
    )


def _run_sync(args, runtime):
    return sync_runtime_mod.cmd_sync(args, settings=runtime.settings)


def _run_verify_backup(args, runtime):
    return sync_runtime_mod.cmd_verify_backup(args, settings=runtime.settings)


def _configure_restore(parser):
    parser.add_argument(
        "--force",
        action="store_true",
        help="restore even though the armed run has already recorded verdicts (restore normally "
        "refuses, because materializing the durable snapshot rolls that run out of history.db). "
        "The run's verdicts are re-folded from its run directory afterwards.",
    )
    parser.add_argument(
        "--run",
        default="",
        help="run id the in-progress guard checks for recorded verdicts (default: the armed "
        ".current_run). This does NOT limit what gets restored — use --hydrate-run for that",
    )
    parser.add_argument(
        "--hydrate-run",
        dest="hydrate_run",
        default="",
        help="restore ONLY this run's trees (runs/<id> and reports/_runs/<id>) instead of the whole "
        "runtime tree — the one-run handoff / partial-recovery path",
    )


def _run_restore(args, runtime):
    return sync_runtime_mod.cmd_restore(args, settings=runtime.settings, history_db=runtime.history_db())


def _configure_reset(parser):
    parser.add_argument("--yes", action="store_true")
    # The durable repository is never touched by `reset`, so the only choice left is whether the
    # locally-rendered reports survive the wipe.
    parser.add_argument(
        "--keep-reports",
        dest="keep_reports",
        action="store_true",
        help="keep locally-rendered reports instead of rebuilding reports/ from scratch",
    )


def _run_reset(args, runtime):
    return sync_runtime_mod.cmd_reset(
        args,
        settings=runtime.settings,
        history_db=runtime.history_db(),
        dashboard=lambda: report_commands_mod.cmd_dashboard(runtime.settings, None),
    )


def _configure_diff(parser):
    parser.add_argument("runA")
    parser.add_argument("runB")


# ---------------- verdicts, findings and the audit ----------------
