"""Report-tree adapters bound to the CLI runtime."""

from __future__ import annotations

from collections.abc import Callable

from dastlib import run_folder
from dastlib.findings import decision_backfill as decision_backfill_mod
from dastlib.reporting import commands as report_commands_mod


def triage_refresh(runtime):
    """Return the report callback that refreshes triage data."""
    from dastlib.triage import board as triage_board_mod

    return lambda connection: triage_board_mod.triage_refresh(
        connection,
        runs_dir=runtime.layout.runs_dir,
        reports_dir=runtime.layout.reports_dir,
        load_spec=runtime.load_spec,
    )


def triage_export(runtime):
    """Return the report callback that exports triage data."""
    from dastlib.triage import board as triage_board_mod

    return lambda connection: triage_board_mod.triage_export(
        connection,
        reports_dir=runtime.layout.reports_dir,
    )


def triage_board_write(runtime):
    """Return the report callback that renders the triage board."""
    from dastlib.triage import board as triage_board_mod

    return lambda connection: triage_board_mod.triage_board_write(
        connection,
        layout=runtime.layout,
        load_spec=runtime.load_spec,
    )


def build_run_archive(runtime):
    """Return the archive builder bound to the runtime layout."""
    from dastlib.reporting import archive as archive_mod

    return lambda run_id, run_data: archive_mod.build_run_archive(run_id, run_data, layout=runtime.layout)


def run_dashboard(args, runtime):
    return report_commands_mod.cmd_dashboard(runtime.settings, args)


def run_report(args, runtime):
    """Backfill derived traces and render one report tree."""
    try:
        target = run_folder.meta(runtime.layout.runs_dir, args.run_id).get("target") or ""
        decision_backfill_mod.backfill_decisions(
            args.run_id,
            runs_dir=runtime.layout.runs_dir,
            reports_dir=runtime.layout.reports_dir,
            history_db=runtime.history_db(),
            target_spec=runtime.load_spec(target) if target else None,
            workspace_dir=runtime.layout.operator_workspace_dir,
        )
    except Exception as error:
        print(f"decision-trace backfill skipped: {type(error).__name__}: {error}")
    return report_commands_mod.cmd_report(
        args,
        settings=runtime.settings,
        history_db=runtime.history_db(),
        load_spec=runtime.load_spec,
        build_archive=build_run_archive(runtime),
        refresh_triage=triage_refresh(runtime),
        write_board=triage_board_write(runtime),
    )


def run_relink(
    args,
    runtime,
    *,
    dashboard: Callable,
    sync: Callable,
    write_board: Callable,
):
    """Relink report projections using late-bound CLI callbacks."""
    return report_commands_mod.cmd_relink(
        args,
        settings=runtime.settings,
        history_db=runtime.history_db(),
        load_spec=runtime.load_spec,
        dashboard=dashboard,
        write_board=write_board,
        sync=sync,
    )


def run_publish(args, *, report: Callable, relink: Callable):
    """Publish through the report and relink callbacks owned by the CLI registry."""
    return report_commands_mod.cmd_publish(args, report=report, relink=relink)
