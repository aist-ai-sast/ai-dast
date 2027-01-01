"""CLI handlers for report generation."""

from __future__ import annotations

import json
import os
import shutil

from markupsafe import Markup

from dastlib import kernel as kernel_mod, report_tree, run_folder, templating as templating_mod
from dastlib.reporting import run_data as run_data_mod
from dastlib.run import production as production_mod

#: The vendored libraries every single-page app inlines, in load order.
_VENDOR_SCRIPTS = ("react.js", "react-dom.js", "htm.js")


def _spa_payload(data):
    """The run or hub payload as a JS literal that is safe inside a `<script>` body.

    Escaping `<` neutralizes script-data delimiters. `json.dumps`'s default ASCII output escapes the
    two JavaScript line separators.
    """
    return Markup(json.dumps(data).replace("<", "\\u003c"))


def render_spa(templates_dir, title, data_var, data, app_file):
    """Assemble a self-contained React(htm) single-page app: vendored libs + css + embedded data +
    app, all inlined, so it works on file:// and on the shared drive, offline."""
    return templating_mod.render(
        templates_dir,
        "spa.html.j2",
        title=title,
        data_var=data_var,
        payload=_spa_payload(data),
        css=templating_mod.asset(templates_dir, "report.css"),
        vendor=Markup(
            "\n".join(
                templating_mod.asset(templates_dir, os.path.join("vendor", filename)) for filename in _VENDOR_SCRIPTS
            )
        ),
        app=templating_mod.asset(templates_dir, app_file),
    )


def cmd_dashboard(settings, _args):
    """Write the runtime dashboard redirect to the reports hub.

    Lives beside `build_hub` because it is the entry point INTO the hub this module renders — the
    runtime root's index.html exists only to forward there. It is the runtime root's page rather than
    the report tree's, which is why it is written directly instead of through `report_tree`.
    """
    layout = settings.layout
    dashboard_path = os.path.join(layout.history_dir, "index.html")
    try:
        kernel_mod.atomic_write(
            dashboard_path,
            templating_mod.render(layout.report_templates_dir, "dashboard.html.j2"),
        )
        print(f"dashboard -> {dashboard_path} (redirect to reports hub)")
    except Exception as error:
        print(f"dashboard: {error}")


def build_hub(db_connection, *, settings, load_spec):
    """Regenerate the self-contained reports hub."""
    layout = settings.layout
    reports_dir = layout.reports_dir
    if not os.path.isdir(reports_dir):
        try:
            os.makedirs(reports_dir, exist_ok=True)
        except Exception:
            return
    hub_data = run_data_mod.build_hub_data(
        db_connection,
        layout=layout,
        load_spec=load_spec,
        engagement=settings.report_engagement,
    )
    try:
        report_tree.write(
            report_tree.hub_index(reports_dir),
            render_spa(layout.report_templates_dir, "DAST — Reports", "__HUB__", hub_data, "hub-app.js"),
        )
        print(f"hub -> {report_tree.hub_index(reports_dir)}")
    except PermissionError:
        print("hub: SKIPPED (reports/ not writable — chown reports/)")


def _copy_run_evidence(runs_dir, reports_dir, run_id):
    """Put the run's evidence and command trail inside the bundle, so the bundle stands alone."""
    evidence_dir = run_folder.evidence_dir(runs_dir, run_id)
    if os.path.isdir(evidence_dir):
        bundle_evidence_dir = report_tree.run_evidence_dir(reports_dir, run_id)
        if os.path.isdir(bundle_evidence_dir):
            shutil.rmtree(bundle_evidence_dir)
        shutil.copytree(evidence_dir, bundle_evidence_dir)
    activity_log_path = run_folder.activity_log_file(runs_dir, run_id)
    if os.path.exists(activity_log_path):
        shutil.copy(activity_log_path, report_tree.run_activity_log(reports_dir, run_id))


def cmd_report(args, *, settings, history_db, load_spec, build_archive, refresh_triage, write_board):
    """Render the per-run report bundle, then rebuild the reports hub."""
    layout = settings.layout
    reports_dir = layout.reports_dir
    db_connection = history_db.connect()
    run_id = args.run_id
    try:
        run_data_mod.clear_finding_drafts(reports_dir)
        refresh_triage(db_connection)
        try:
            run_data = run_data_mod.build_run_data(db_connection, run_id, settings=settings, load_spec=load_spec)
        except production_mod.ArmedSpecUnreadable as error:
            # Rendering without it would publish every confirmed finding as a production gap — a claim
            # about the run, made from a file nobody could read. The hub below still rebuilds.
            print(f"run report: SKIPPED ({error})")
        else:
            bundle_dir = report_tree.run_bundle_dir(reports_dir, run_id)
            try:
                os.makedirs(bundle_dir, exist_ok=True)
                _copy_run_evidence(layout.runs_dir, reports_dir, run_id)
                report_tree.write(
                    report_tree.run_index(reports_dir, run_id),
                    render_spa(layout.report_templates_dir, f"DAST run {run_id}", "__RUN__", run_data, "run-app.js"),
                )
                report_tree.write(report_tree.run_payload(reports_dir, run_id), json.dumps(run_data, indent=1))
                print(
                    f"run report -> {report_tree.run_index(reports_dir, run_id)}  "
                    f"({len(run_data['verdicts'])} verdicts, {len(run_data['activities'])} logged commands)"
                )
                archive_path = build_archive(run_id, run_data)
                if archive_path:
                    print(f"run archive -> {archive_path}")
                else:
                    print(f"run archive: SKIPPED ({bundle_dir} not writable or empty)")
            except PermissionError:
                print(f"run report: SKIPPED ({bundle_dir} not writable — chown reports/)")
        build_hub(db_connection, settings=settings, load_spec=load_spec)
        # Every report run keeps the static board consistent with history.db.
        try:
            print(f"triage board -> {write_board(db_connection)}")
        except Exception as error:
            print(f"triage board (report): {error}")
    finally:
        db_connection.close()


def cmd_publish(args, *, report, relink):
    """Atomic `report` + `relink`: renders this run's report, then rebuilds the hub/triage
    board and syncs to durable storage — one command that cannot be split into a `report`
    call with no paired `relink` (the footgun the two-call convention invited)."""
    report(args)
    relink(args)


def cmd_relink(args, *, settings, history_db, load_spec, dashboard, write_board, sync):
    """Rebuild dashboard-facing artifacts, then sync them to durable storage."""
    dashboard(args)
    db_connection = history_db.connect()
    try:
        build_hub(db_connection, settings=settings, load_spec=load_spec)
        try:
            print(f"triage board -> {write_board(db_connection)}")
        except Exception as error:
            print(f"triage board (relink): {error}")
    finally:
        db_connection.close()
    # The durability gate raises SystemExit, which this does not catch: a snapshot that did not land is
    # already the caller's non-zero exit. What is caught is a fault in the sync path itself, and it is
    # re-raised after being named — swallowed, it left the run reporting success with its evidence still
    # on the box.
    try:
        sync(args)
    except Exception as error:
        print(f"auto-sync (relink): {error}")
        raise
