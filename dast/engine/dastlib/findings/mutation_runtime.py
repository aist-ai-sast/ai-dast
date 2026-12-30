"""The CLI surface of the finding mutations: what a flag spells, what is printed, how a refusal leaves.

The artifacts these commands author are written by their owners — `authored_artifact_store` for the
reports and the typed run artifacts, `check_publication` for `check_results.json` and
`decisions.json` — neither of which parses an argument or
chooses an exit code. `retract-finding` is the exception and writes its own
table, which `store.history_store` names it the owner of. Separated because the surface and the
artifacts change for different reasons: a flag renamed, against a sidecar's address or a production rule.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys

from pydantic import ValidationError

from dastlib import (
    current_run as current_run_mod,
    kernel as kernel_mod,
    run_folder,
    secret_scrub as secret_scrub_mod,
)
from dastlib.domain import (
    analysis_models as analysis_models_mod,
    check_result_models as check_result_models_mod,
    finding_models as finding_models_mod,
)
from dastlib.findings import aist_validation as aist_validation_mod
from dastlib.findings.authored_artifact_store import (
    republish_production_status,
    store_change_analysis,
    store_curated_finding,
    store_inconclusive_finding,
    store_recon,
)
from dastlib.findings.check_publication import record_check, store_decision_trace


def _current_run_id(history_dir, explicit_run_id=""):
    if explicit_run_id:
        return explicit_run_id
    return current_run_mod.read(history_dir)


def _read_json_command_input(command_args):
    file_argument = getattr(command_args, "file", None)
    # "-" is the conventional spelling for stdin, and every help string here offers it; without
    # this it was taken as a literal filename and failed with a confusing FileNotFoundError.
    if file_argument and file_argument != "-":
        with open(file_argument, encoding="utf-8") as input_file:
            raw_input = input_file.read()
    else:
        raw_input = sys.stdin.read()
    try:
        return json.loads(raw_input)
    except Exception as error:
        print(f"invalid JSON: {error}")
        sys.exit(1)


#: The vocabulary each closed field admits, by the authored field name a refusal should name.
_FIELD_VOCABULARIES = {
    "severity.label": finding_models_mod.GRADES,
    "severity_estimate": finding_models_mod.GRADES,
    "prod_status": analysis_models_mod.PROD_STATUSES,
}


def _authored_finding(shape, payload):
    """The finding this payload describes, or None after naming each field it could not be read as.

    A vocabulary field is a closed type, so a value outside it is refused here rather than stored. The
    refusal is the author's to act on, so it names the field and what that field admits — pydantic's own
    exception would reach the terminal as a traceback listing one error per union member.
    """
    try:
        return shape.model_validate(payload)
    except ValidationError as error:
        refused = {}
        for entry in error.errors():
            name = ".".join(str(part) for part in entry.get("loc", ()) if not str(part).startswith("literal["))
            refused.setdefault(name or "finding", entry.get("input"))
        for name, value in refused.items():
            vocabulary = _FIELD_VOCABULARIES.get(name)
            if vocabulary is None:
                print(f"set-finding: {name} does not accept {value!r}", file=sys.stderr)
                continue
            print(
                f"set-finding: {name} {value!r} must be one of {list(vocabulary)} — write the "
                "value alone; what qualifies it stays in the verdict",
                file=sys.stderr,
            )
        return None


def _finding_signals_valid(finding):
    errors = aist_validation_mod.authoring_errors(finding)
    for error in errors:
        print(f"set-finding: {error}", file=sys.stderr)
    return not errors


def _check_result_record(command_args, redact):
    """The row this call records, with the two fields the agent wrote in prose passed through `redact`.

    `hypothesis` and `reasoning` are where a check-runner states what it tried and what came back, so
    they carry response text; the rest of the row is an identifier, a status or a sequence list.
    """
    return check_result_models_mod.RecordedCheckResult(
        target=command_args.target,
        item=command_args.item,
        status=command_args.status,
        hypothesis=redact(command_args.hypothesis or ""),
        reasoning=redact(command_args.reasoning or ""),
        evidence_seqs=command_args.evidence_seqs or "",
        evidence_files=command_args.evidence_files or "",
        severity=command_args.severity,
        check_id=getattr(command_args, "check_id", "") or "",
    )


def _parse_observed_spec(observed_spec):
    """`463=HTTP 200 uid=997|476=not present` -> {"463": "HTTP 200 uid=997", ...} (keyed by seq)."""
    observed_by_seq = {}
    for part in (observed_spec or "").split("|"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        seq_text, _, text = part.partition("=")
        observed_by_seq[seq_text.strip()] = text.strip()
    return observed_by_seq


def _decision_step(sequence_text, why, observed, redact):
    sequence_text = sequence_text.strip()
    return analysis_models_mod.DecisionFlowStep(
        seq=int(sequence_text) if sequence_text.isdigit() else sequence_text,
        why=redact(why.strip()),
        observed=redact(observed),
    )


def _decision_flow_steps(flow_spec, observed_spec, redact):
    """One step per seq either `--flow` or `--observed` names, in that order.

    A measurement is evidence whether or not the author also wrote a sentence about that step, and the two
    options are keyed on the same seq — so a seq named by only one of them is a step with one half.
    """
    observed_by_seq = _parse_observed_spec(observed_spec)
    steps = []
    claimed = set()
    for part in (flow_spec or "").split("|"):
        part = part.strip()
        if not part:
            continue
        sequence_text, _, why = part.partition(":")
        claimed.add(sequence_text.strip())
        steps.append(_decision_step(sequence_text, why, observed_by_seq.get(sequence_text.strip(), ""), redact))
    steps.extend(
        _decision_step(sequence_text, "", observed, redact)
        for sequence_text, observed in observed_by_seq.items()
        if sequence_text not in claimed
    )
    return steps


def cmd_check(args, *, layout, history_db, load_spec, render_finding, render_inconclusive_finding):
    """Record a per (target x checklist-item) verdict."""
    runs_dir = layout.runs_dir
    run_id = _current_run_id(layout.history_dir, args.run_id)
    if not run_id:
        print("no run_id (pass --run-id or run snapshot first)")
        return
    check_id = str(getattr(args, "check_id", "") or "").strip()
    if not check_id:
        print("check: --check-id must be nonblank", file=sys.stderr)
        return 3
    args.check_id = check_id
    redactor = secret_scrub_mod.project_redactor(layout.project_root, layout.database_path)
    check_record = _check_result_record(args, redactor)
    try:
        published = record_check(runs_dir, run_id, check_record, redactor=redactor)
        superseded, same_item_elsewhere = published.superseded, published.same_item_elsewhere
    except ValueError as error:
        print(f"check: {error}", file=sys.stderr)
        return 3
    if same_item_elsewhere:
        print(
            f"  note: this item text is already recorded under target(s) "
            f"{sorted({r.target for r in same_item_elsewhere})} — recording a SEPARATE row. "
            f"Pass the original --target to update that one instead."
        )
    for row in superseded:
        print(
            f"  note: updating existing verdict for check_id {row.check_id!r}: "
            f"{row.status} -> {check_record.status}"
        )

    redactor.announce("this verdict's hypothesis and reasoning")
    verb = "updated" if superseded else "recorded"
    print(f"{verb} check: [{args.target}] {args.item} -> {args.status}")
    if not check_result_models_mod.is_production_validation(check_id):
        return None
    try:
        republished = republish_production_status(
            run_id,
            published.record,
            layout=layout,
            history_db=history_db,
            load_spec=load_spec,
            render_finding=render_finding,
            render_inconclusive_finding=render_inconclusive_finding,
            redactor=redactor,
        )
    except (OSError, ValueError, sqlite3.Error) as refusal:
        print(f"check: the verdict is recorded, but its finding's report was not updated: {refusal}", file=sys.stderr)
        return 3
    for finding in (row.finding for row in republished):
        print(
            f"  note: the published report {finding.title!r} now states "
            f"{finding.prod_status or 'no production status'}. Its text was written before this verdict: "
            f"check what it says about production. The run's own page takes the status from `dast reindex` and then "
            f"`dast report {run_id}`, "
            f"and an envelope already exported from `dast export-findings {run_id}`"
        )
    return None


def _announce_replaced_prod_status(stated, published):
    """Tell the author their production status was not the one published, and where that answer is recorded."""
    if stated.prod_status and stated.prod_status != published.prod_status:
        print(
            f"  note: prod_status {stated.prod_status!r} was not published; the run's own answer is "
            f"{published.prod_status or 'blank'!r}. Record the production re-test with `dast check --check-id "
            f"{check_result_models_mod.PRODVAL_PREFIX}<check-id> --target <production address>` and its "
            "--evidence-seqs or --evidence-files"
        )


def cmd_set_decision(args, *, runs_dir, project_root, database_path):
    """Record a verdict decision trace so the report can render the decision flow."""
    redactor = secret_scrub_mod.project_redactor(project_root, database_path)
    flow = _decision_flow_steps(args.flow, getattr(args, "observed", ""), redactor)
    trace = analysis_models_mod.DecisionTrace(
        verdict=args.verdict or "",
        summary=redactor(args.summary or ""),
        flow=flow,
        conclusion=redactor(args.conclusion or ""),
        origin=getattr(args, "origin", "") or analysis_models_mod.ORIGIN_AUTHORED,
        ruled_out=redactor(getattr(args, "ruled_out", "") or ""),
    )
    decision_key = store_decision_trace(
        runs_dir, args.run_id, target=args.target, item=args.item, trace=trace, redactor=redactor
    )
    decisions_path = run_folder.decisions_file(runs_dir, args.run_id)
    redactor.announce("this trace's prose fields")
    print(f"decision recorded: {decision_key!r} — {len(flow)} step(s) -> {decisions_path}")


def cmd_set_finding(args, *, layout, history_db, load_spec, render_finding):
    """Store a structured finding and render the curated per-finding report."""
    redactor = secret_scrub_mod.project_redactor(layout.project_root, layout.database_path)
    finding = _authored_finding(finding_models_mod.CuratedFinding, redactor.payload(_read_json_command_input(args)))
    if finding is None or not _finding_signals_valid(finding):
        return 3
    # The owner refuses a finding it cannot settle — a source verdict that no longer exists, a run
    # whose production standing is unreadable. Those are refusals like every other one this command
    # makes, and they leave by the same exit code rather than as a traceback.
    try:
        published = store_curated_finding(
            finding,
            run_id=args.run_id,
            layout=layout,
            history_db=history_db,
            load_spec=load_spec,
            render_finding=render_finding,
            redactor=redactor,
        )
    except ValueError as refusal:
        print(f"set-finding: {refusal}", file=sys.stderr)
        return 3
    _announce_replaced_prod_status(finding, published.finding)
    return 0


def cmd_set_inconclusive_finding(
    args,
    *,
    layout,
    history_db,
    load_spec,
    render_inconclusive_finding,
    refresh_board,
    export_board,
    write_board,
):
    """Store a source-confirmed-but-not-live-verified finding and render its standalone report.

    Mirrors cmd_set_finding but for status=inconclusive verdicts that carry a worked-out hypothesis
    and reasoning (not a settled vuln/safe verdict) — see finding_models.InconclusiveFinding.

    The three board callables are the triage side of the overlap note: the board is refreshed before a
    fid exists to attach the note to, and rebuilt after. They arrive from the caller because `triage`
    resolves its own locations.
    """
    redactor = secret_scrub_mod.project_redactor(layout.project_root, layout.database_path)
    finding = _authored_finding(
        finding_models_mod.InconclusiveFinding, redactor.payload(_read_json_command_input(args))
    )
    if finding is None or not _finding_signals_valid(finding):
        return 3
    try:
        published = store_inconclusive_finding(
            finding,
            run_id=args.run_id,
            layout=layout,
            history_db=history_db,
            load_spec=load_spec,
            render_inconclusive_finding=render_inconclusive_finding,
            refresh_board=refresh_board,
            export_board=export_board,
            write_board=write_board,
            redactor=redactor,
        )
    except ValueError as refusal:
        print(f"set-inconclusive-finding: {refusal}", file=sys.stderr)
        return 3
    _announce_replaced_prod_status(finding, published.finding)
    return 0


def cmd_retract_finding(args, *, reports_dir, history_db):
    """Mark a published finding as overturned by a later run."""
    matches = []
    for root, _dirs, files in os.walk(reports_dir):
        for name in files:
            if not name.endswith(".html"):
                continue
            full = os.path.join(root, name)
            relative = os.path.relpath(full, reports_dir)
            if args.report.lower() in relative.lower():
                matches.append(relative)
    if not matches:
        print(f"retract-finding: no rendered report under {reports_dir} matches {args.report!r}")
        sys.exit(2)
    if len(matches) > 1 and not args.all:
        print(f"retract-finding: {args.report!r} matches {len(matches)} reports — narrow it, or pass --all:")
        for relative in sorted(matches):
            print("   ", relative)
        sys.exit(2)

    connection = history_db.connect()
    for relative in sorted(matches):
        program = relative.split(os.sep)[0] if os.sep in relative else ""
        connection.execute(
            "INSERT OR REPLACE INTO retracted_findings(report_path, program, reason, "
            "retracted_by_run, retracted_at) VALUES (?,?,?,?,?)",
            (relative, program, args.reason, args.run_id or "", kernel_mod.now_iso()),
        )
        print(f"retracted: {relative}")
    connection.commit()
    connection.close()
    print(f"reason: {args.reason}")
    print("run `dast publish <run_id>` (or `relink`) to refresh the triage board.")


def cmd_set_analysis(args, *, runs_dir, project_root, database_path):
    """Store change-analysis output so the run report can render it.

    Redacted like the other agent-written artifacts here, and for the same reason: the change analyst
    quotes the diff window it is reading, so a hardcoded credential in the product source lands in
    `security_relevant[].change` or `.why` by the ordinary use of the field — and `reporting` loads this
    file into the run report, which is published and zipped.
    """
    redactor = secret_scrub_mod.project_redactor(project_root, database_path)
    analysis = store_change_analysis(runs_dir, args.run_id, _read_json_command_input(args), redactor=redactor)
    change_analysis_path = run_folder.change_analysis_file(runs_dir, args.run_id)
    redactor.announce("this change analysis")
    print(
        f"change analysis stored -> {change_analysis_path}  ({len(analysis.prioritized_checks)} prioritized check(s))"
    )


def cmd_set_recon(args, *, runs_dir, project_root, database_path):
    """Validate, redact and store Phase-0 reconnaissance as its own durable research result."""
    redactor = secret_scrub_mod.project_redactor(project_root, database_path)
    artifact = store_recon(runs_dir, args.run_id, _read_json_command_input(args), redactor=redactor)
    path = run_folder.recon_file(runs_dir, args.run_id)
    redactor.announce("this reconnaissance artifact")
    print(
        json.dumps(
            {
                "status": "stored",
                "artifact": os.path.relpath(path, run_folder.run_dir(runs_dir, args.run_id)),
                "observations": len(artifact.observations),
                "candidate_surfaces": len(artifact.candidate_surfaces),
                "anomalies": len(artifact.anomalies),
            },
            sort_keys=True,
        )
    )
