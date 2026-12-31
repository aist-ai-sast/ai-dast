"""Persist and render finding triage state and its status vocabulary."""

from __future__ import annotations

import functools
import hashlib
import json
import os
import sys
from dataclasses import dataclass

from markupsafe import Markup

from dastlib import (
    finding_sidecar as finding_sidecar_mod,
    kernel as kernel_mod,
    report_tree,
    templating as templating_mod,
)
from dastlib.domain import triage_models as triage_models_mod
from dastlib.domain.check_result_models import (
    AUDITED_STATUS_SQL,
    NOT_DERIVED_VERDICT_SQL,
    UNVERIFIED_STATUS,
    ResultAddress,
    VerdictStatus,
    is_derived_check_id,
)
from dastlib.domain.triage_models import SeedStatus
from dastlib.findings import check_publication as check_publication_mod
from dastlib.registry import targets as targets_mod
from dastlib.triage import report_scanner as report_scanner_mod, status_store as status_store_mod

SEED_STATUSES = status_store_mod.SEED_STATUSES
GRADED_SEVERITIES = report_scanner_mod.GRADED_SEVERITIES
DISPOSITION_CARRY = status_store_mod.DISPOSITION_CARRY
ScannedFindingReport = report_scanner_mod.ScannedFindingReport
FindingReportCluster = report_scanner_mod.FindingReportCluster
migration_completed = status_store_mod.migration_completed
record_migration_completed = status_store_mod.record_migration_completed
reopen_migration = status_store_mod.reopen_migration
status_exists = status_store_mod.status_exists
next_status_order = status_store_mod.next_status_order
add_status = status_store_mod.add_status
triage_seed = status_store_mod.triage_seed
sev_of = report_scanner_mod.sev_of
norm_title = report_scanner_mod.norm_title
report_meta = report_scanner_mod.report_meta
sidecar_path_for = report_scanner_mod.sidecar_path_for
read_finding_sidecar = report_scanner_mod.read_finding_sidecar
board_severity = report_scanner_mod.board_severity
ignored_report = report_scanner_mod.ignored_report
scan_finding_reports = report_scanner_mod.scan_finding_reports

for _public_type in (ScannedFindingReport, FindingReportCluster):
    _public_type.__module__ = __name__


#: The board page, under the one template root every page the engine renders comes from.
BOARD_TEMPLATE = "triage-board.html"


@dataclass(frozen=True)
class CheckResultIndexRow:
    run_id: str
    program: str
    normalized_item: str
    status: str
    verdict_id: str = ""


def board_export_path(reports_dir):
    return report_tree.board_export(reports_dir)


#: Severity vocabulary shared by extraction, validation, and ordering.
#: The grades the board ranks and filters by, worst first — the payload vocabulary minus `Info`, which
#: this surface treats as ungraded rather than as a rank of its own.
def _check_result_index(db_connection, runs_dir, load_spec):
    run_target_names = {
        run_id: target_name
        for run_id, target_name in db_connection.execute("SELECT run_id,target FROM runs").fetchall()
    }
    check_rows = []
    for run_id, _target_host, item, status, check_id, verdict_id in db_connection.execute(
        "SELECT run_id,target,item,status,check_id,verdict_id FROM check_results"
    ).fetchall():
        if is_derived_check_id(check_id):
            continue
        program = targets_mod.program_for_run(
            run_id,
            load_spec=load_spec,
            runs_dir=runs_dir,
            target_names=(run_target_names.get(run_id) or "",),
            default="misc",
        )
        check_rows.append(
            CheckResultIndexRow(
                run_id=run_id,
                program=program,
                normalized_item=norm_title(item),
                status=status,
                verdict_id=verdict_id,
            )
        )
    return check_rows


def _cluster_verdict_and_runs(cluster, check_rows, known_run_ids):
    """A finding belongs to the run(s) that REPORTED it — its curated report filename is
    `<run_id>_<slug>.html`. Derive `runs` from that (tight), NOT from loose title-token
    overlap across every run (which wrongly linked unrelated runs and mislabeled findings).
    The verdict is then read only from those owning runs' check_results."""
    matched_run_ids = set()
    for report_row in cluster.reports:
        for run_id in known_run_ids:
            if report_row.filename.startswith(run_id + "_"):
                matched_run_ids.add(run_id)
                break

    # An Inconclusive Finding Report IS inconclusive — `set-inconclusive-finding` rendered it and
    # named it `..._inconclusive.html`. Deriving its verdict by title-token overlap instead lets a
    # confirmed finding about the same route capture it (both are titled after the same endpoint),
    # and the board then refuses to hide it behind the "Show inconclusive" filter.
    if cluster.reports and all(
        report_row.filename.lower().endswith(f"{report_tree.INCONCLUSIVE_SUFFIX}.html")
        for report_row in cluster.reports
    ):
        return "inconclusive", sorted(matched_run_ids)

    # A curated report records the exact verdict it was authored from. Use that link when it
    # exists: matching a human-written report TITLE against a verdict ITEM by token overlap is a
    # guess: an unrelated verdict can share more title tokens than the report's actual source.
    linked_ids = {report_row.source_verdict_id for report_row in cluster.reports if report_row.source_verdict_id}
    if linked_ids:
        statuses = [row.status for row in check_rows if row.run_id in matched_run_ids and row.verdict_id in linked_ids]
        return ("vuln" if "vuln" in statuses else statuses[0] if statuses else ""), sorted(matched_run_ids)
    linked_items = {norm_title(report_row.source_item) for report_row in cluster.reports if report_row.source_item}
    if linked_items:
        linked_statuses = [
            check_row.status
            for check_row in check_rows
            if check_row.run_id in matched_run_ids and check_row.normalized_item in linked_items
        ]
        if linked_statuses:
            return ("vuln" if "vuln" in linked_statuses else linked_statuses[0]), sorted(matched_run_ids)

    program_name = cluster.program.split("/")[-1]
    wanted_tokens = set(cluster.normalized_title.split())
    best_overlap = 0
    best_verdict = ""
    for check_row in check_rows:
        if check_row.run_id not in matched_run_ids or check_row.program != program_name:
            continue
        check_tokens = set(check_row.normalized_item.split())
        if not report_scanner_mod.significant_overlap(wanted_tokens, check_tokens):
            continue
        token_overlap = len(wanted_tokens & check_tokens)
        if token_overlap > best_overlap:
            best_overlap = token_overlap
            best_verdict = check_row.status
        # A confirmed finding is never softened by an overlapping residual: these clusters are
        # curated CONFIRMED reports (the inconclusive ones returned above), and such a report
        # routinely sits alongside `inconclusive` rows recording its own open axes, which often
        # share more title tokens than the `vuln` row itself.
        if check_row.status == VerdictStatus.VULN:
            best_verdict = "vuln"
    return best_verdict, sorted(matched_run_ids)


def _cluster_severity(cluster):
    if cluster.representative_report.severity:
        return cluster.representative_report.severity
    return next((report_row.severity for report_row in cluster.reports if report_row.severity), "")


def _finding_uid(program, normalized_title):
    return hashlib.sha1((program + ":" + normalized_title).encode()).hexdigest()[:16]


def _has_a_decision(decision):
    """Whether a `triage` decision records a human act.

    `triage set` creates a row with `status="not_reviewed"` and nothing else, so a row's existence is not a
    decision. Both guards in the migration test this same predicate — an asymmetry between them is how a
    decision-free row comes to block a carry permanently, or to be counted as one that happened.
    """
    return bool(
        decision.status != SeedStatus.NOT_REVIEWED or decision.jira or decision.dup_of or decision.note
    )


#: The `triage` columns in the order `TriageDecision.from_db_row` reads them.
_DECISION_COLUMNS = "status, jira, dup_of, note, updated_by, updated_at"


def _carry_dispositions_to_moved_uids(c, clusters):
    """Move a human disposition to the uid its finding is keyed under now.

    `finding_uid` is derived from the finding's title, and the title's source changed when the sidecar became
    the authority — so for a finding whose rendered title had been truncated, the uid moves and the status,
    Jira link, `dup_of` and note a person entered would be left behind with no error. That is the loss this
    carries across, and it is why the sidecar switch is not a read-side change only.

    Keyed on nothing that moves: the cluster knows both titles, so the old uid is computed rather than looked
    up. Idempotent — after a row moves there is nothing under the old uid, so a later refresh finds nothing
    to do.

    **A uid that is some other cluster's CURRENT key is never taken from.** Two clusters in one program can
    reach the same normalised title from opposite directions — an older pre-sidecar report whose rendered
    title was already the truncated form clusters under that title, which is exactly what a newer report's
    legacy key normalises to. Moving then deletes a live finding's decision and files it against a finding
    nobody judged. So every cluster's current uid is collected first and excluded as a source.

    Returns `(moved, skipped)`. A skip is counted and named rather than silent, because its outcome —
    a decision left attached to nothing — is indistinguishable from there having been nothing to move.
    """
    current_uids = {_finding_uid(cluster.program, cluster.identity_key) for cluster in clusters}
    destinations = {}
    for cluster in clusters:
        for title in cluster.legacy_normalized_titles():
            destinations.setdefault(_finding_uid(cluster.program, title), set()).add(
                _finding_uid(cluster.program, cluster.identity_key))
    moved = 0
    skipped = []
    for cluster in clusters:
        new_uid = _finding_uid(cluster.program, cluster.identity_key)
        for legacy_title in cluster.legacy_normalized_titles():
            old_uid = _finding_uid(cluster.program, legacy_title)
            if old_uid == new_uid or old_uid in current_uids:
                continue
            row = c.execute(
                f"SELECT {_DECISION_COLUMNS} FROM triage WHERE finding_id=?",  # noqa: S608
                (old_uid,),
            ).fetchone()
            if not row or not _has_a_decision(triage_models_mod.TriageDecision.from_db_row(row)):
                continue
            if len(destinations[old_uid]) != 1:
                skipped.append((old_uid, new_uid))
                continue
            existing = c.execute(
                f"SELECT {_DECISION_COLUMNS} FROM triage WHERE finding_id=?", (new_uid,)  # noqa: S608
            ).fetchone()
            if existing and _has_a_decision(triage_models_mod.TriageDecision.from_db_row(existing)):
                # The more recent human act wins, and the older one is left where a person can still find
                # it rather than being overwritten.
                skipped.append((old_uid, new_uid))
                continue
            c.execute(
                "INSERT OR REPLACE INTO triage "
                "(finding_id, status, jira, dup_of, note, updated_by, updated_at) VALUES (?,?,?,?,?,?,?)",
                (new_uid, *row),
            )
            c.execute("DELETE FROM triage WHERE finding_id=?", (old_uid,))
            moved += 1
    return moved, skipped


def _cluster_row(cluster, verdict, run_ids):
    finding_uid = _finding_uid(cluster.program, cluster.identity_key)
    representative_report = cluster.representative_report
    return (
        finding_uid,
        cluster.program,
        _cluster_severity(cluster),
        representative_report.title,
        representative_report.relative_path,
        json.dumps(run_ids),
        verdict,
        "",
        kernel_mod.now_utc_z(),
    )


def _retracted_report_paths(c):
    """Report paths a later run overturned — see the `retracted_findings` table comment."""
    try:
        return {row[0] for row in c.execute("SELECT report_path FROM retracted_findings")}
    except Exception:
        return set()


def triage_refresh(c, *, runs_dir, reports_dir, load_spec):
    triage_seed(c)
    carry_pending = not migration_completed(c, DISPOSITION_CARRY)
    report_rows = scan_finding_reports(reports_dir, carry_pending=carry_pending)
    carry_pending = carry_pending or any(row.finding_key for row in report_rows)
    report_clusters = report_scanner_mod.merge_dated_report_clusters(
        report_scanner_mod.cluster_report_rows(report_rows)
    )
    check_rows = _check_result_index(c, runs_dir, load_spec)
    known_run_ids = [row[0] for row in c.execute("SELECT run_id FROM runs").fetchall()]
    retracted_paths = _retracted_report_paths(c)
    triage_rows = []
    for cluster in report_clusters:
        verdict, run_ids = _cluster_verdict_and_runs(cluster, check_rows, known_run_ids)
        # A retraction overrides whatever the check rows say: the finding was wrong, so the
        # board must stop presenting it as live rather than merely showing a stale verdict.
        if any(report_row.relative_path in retracted_paths for report_row in cluster.reports):
            verdict = "retracted"
        triage_rows.append(_cluster_row(cluster, verdict, run_ids))
    # What the board held before this scan, read before the rebuild below replaces it. A tree that is
    # still being restored presents a SUBSET, and a subset is indistinguishable from a finished migration
    # by anything the scan itself can see.
    indexed_before = c.execute("SELECT COUNT(*) FROM triage_findings").fetchone()[0]
    if carry_pending:
        moved, skipped = _carry_dispositions_to_moved_uids(c, report_clusters)
        if moved:
            print(f"triage: carried {moved} human disposition(s) to the finding uid the sidecar title produces")
        for old_uid, new_uid in skipped:
            print(
                f"triage: preserved the decision under {old_uid}; migration to {new_uid} is ambiguous or conflicts. "
                "Reconcile the retained disposition explicitly."
            )
        # A skipped pair still requires reconciliation, so it keeps the migration open.
        #
        # The other two conjuncts are about what the scan SAW, because closing the migration is permanent
        # and a decision left under a superseded uid is never looked for again. A scan of no reports
        # produces no skips either, so `not skipped` alone would read "finished" from an absence of input.
        # A scan of FEWER reports than the board already held is the same failure one step in: a restored
        # tree presents a subset while it is being written, and `triage_refresh` is reached by `report` and
        # `set-inconclusive-finding` as well as by the operator, so the subset is what one of them sees.
        # Reports genuinely retired shrink the count once and the next refresh closes normally.
        if report_clusters and len(report_clusters) >= indexed_before and not skipped:
            record_migration_completed(c, DISPOSITION_CARRY)
    c.execute("DELETE FROM triage_findings")
    c.executemany(
        "INSERT OR REPLACE INTO triage_findings "
        "(finding_uid, program, severity, title, report_path, runs, verdict, prod, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        triage_rows,
    )
    c.commit()
    return len(triage_rows)


def _run_matches_program(run_id, run_data, program, *, runs_dir, load_spec):
    resolved_program = targets_mod.program_for_run(
        run_id,
        load_spec=load_spec,
        runs_dir=runs_dir,
        target_names=((run_data.get("target_ctx") or {}).get("name", ""),),
        default="misc",
    )
    return resolved_program == program.split("/")[-1]


def _whitebox_context(severity, program, verdict, run_id, run_data):
    target_context = run_data.get("target_ctx") or {}
    environment = target_context.get("environment") or {}
    aws_context = target_context.get("aws") or {}
    return triage_models_mod.TriageWhiteboxContext(
        severity=severity or "",
        program=program,
        target=verdict.get("target") or target_context.get("name") or "",
        tier=environment.get("tier") or "",
        host=environment.get("host") or "",
        stand=run_data.get("stand") or "",
        build=aws_context.get("version") or (target_context.get("source_pin") or {}).get("commit") or "",
        run_id=run_id,
        date=run_data.get("date") or "",
        verdict=verdict.get("status") or "",
    )


def triage_whitebox(program, title, sev, runs, *, runs_dir, reports_dir, load_spec, report_of):
    """How the run that speaks for this row decided it. `report_of` answers a run's published report of a verdict."""
    wanted_tokens = set(norm_title(title).split())
    best_match = None
    for run_id in sorted(runs, reverse=True):
        run_data = report_scanner_mod.load_run_payload(reports_dir, run_id)
        if not _run_matches_program(run_id, run_data, program, runs_dir=runs_dir, load_spec=load_spec):
            continue
        for verdict in run_data.get("verdicts") or []:
            token_overlap = len(wanted_tokens & set(norm_title(verdict.get("item", "")).split()))
            if token_overlap < 2:
                continue
            match_key = (token_overlap, 1 if verdict.get("decision") else 0, run_id)
            if best_match is None or match_key > best_match[0]:
                best_match = (match_key, run_id, verdict, run_data)
    if not best_match:
        return None
    _, run_id, verdict, run_data = best_match
    published = report_of(run_id, verdict)
    return triage_models_mod.TriageWhitebox(
        context=_whitebox_context(sev, program, verdict, run_id, run_data),
        decision=verdict.get("decision"),
        hypothesis=verdict.get("hypothesis") or "",
        reasoning=verdict.get("reasoning") or "",
        item=verdict.get("item") or "",
        prod_status=published.prod_status if published is not None else "",
        run_report="_runs/" + run_id + "/index.html",
    )


def triage_rows(c, *, runs_dir, reports_dir, load_spec, program=None, status=None):
    triage_seed(c)
    if not c.execute("SELECT COUNT(*) FROM triage_findings").fetchone()[0]:
        triage_refresh(c, runs_dir=runs_dir, reports_dir=reports_dir, load_spec=load_spec)
    finding_rows = []

    @functools.cache
    def published_by(run_id):
        recorded = check_publication_mod.projected_recorded_results(runs_dir, run_id)
        return finding_sidecar_mod.for_run(reports_dir, run_id), recorded

    def report_of(run_id, verdict):
        findings, recorded = published_by(run_id)
        address = ResultAddress(
            verdict_id=verdict.get("verdict_id") or "", item=verdict.get("item") or "",
            target=verdict.get("target") or "",
        )
        # A run reported before its page carried verdict identities is resolved by its recorded verdicts.
        named = finding_sidecar_mod.for_result_identity(
            findings, item=address.item, target=address.target, results=recorded,
            verdict_id=recorded.identity_of(address) or address.verdict_id,
        )
        return named[0] if len(named) == 1 else None

    rows = c.execute(
        "SELECT finding_uid,program,severity,title,report_path,runs,verdict,updated_at "
        "FROM triage_findings ORDER BY program,title"
    )
    for finding_uid, finding_program, severity, title, report_path, run_ids_json, verdict, _updated in rows:
        if program and finding_program != program:
            continue
        triage_decision_row = c.execute(
            f"SELECT {_DECISION_COLUMNS} FROM triage WHERE finding_id=?",  # noqa: S608
            (finding_uid,),
        ).fetchone()
        decision = triage_models_mod.TriageDecision.from_db_row(triage_decision_row)
        if status and decision.status != status:
            continue
        run_ids = json.loads(run_ids_json or "[]")
        finding_rows.append(
            triage_models_mod.TriageFinding(
                fid=finding_uid,
                title=title,
                program=finding_program,
                severity=severity,
                report=report_path,
                runs=run_ids,
                verdict=verdict,
                wb=triage_whitebox(
                    finding_program,
                    title,
                    severity,
                    run_ids,
                    runs_dir=runs_dir,
                    reports_dir=reports_dir,
                    load_spec=load_spec,
                    report_of=report_of,
                ),
                status=decision.status,
                jira=decision.jira,
                dup_of=decision.dup_of,
                note=decision.note,
                updated_by=decision.updated_by,
                updated_at=decision.updated_at,
            )
        )
    severity_rank = {grade: rank for rank, grade in enumerate(GRADED_SEVERITIES)} | {"": 9}
    finding_rows.sort(key=lambda row: (severity_rank.get(row.severity, 9), row.program, row.title.lower()))
    return [row.model_dump(mode="json") for row in finding_rows]


def resolve_fid(c, key):
    if c.execute("SELECT 1 FROM triage_findings WHERE finding_uid=?", (key,)).fetchone():
        return key
    rows = c.execute(
        "SELECT finding_uid,title FROM triage_findings WHERE finding_uid LIKE ? OR lower(title) LIKE ?",
        ("%" + key + "%", "%" + key.lower() + "%"),
    ).fetchall()
    if len(rows) == 1:
        return rows[0][0]
    if len(rows) > 1:
        print("ambiguous key; matches:")
        for row in rows:
            print("   ", row[0], "|", row[1][:60])
        sys.exit(2)
    print(f"no finding matches '{key}'")
    sys.exit(2)


def finding_uid_for_report_path(c, suffix):
    """The board id of the finding whose stored report path ends with `suffix`, or nothing.

    Nothing when SEVERAL rows match as well as when none does, which is the difference that matters:
    `report_path` holds a whole path while a caller holds a file name, so a name that is also the tail
    of another run's path matches both — and acting on whichever row the database happened to return
    first writes to the wrong finding. A publication cannot refuse the way `resolve_fid` does, which
    exits for an operator, so it declines instead.
    """
    rows = c.execute(
        "SELECT finding_uid FROM triage_findings WHERE report_path LIKE ?", ("%" + suffix,)
    ).fetchall()
    return rows[0][0] if len(rows) == 1 else None


def triage_set(c, fid, by="cli", **kw):
    """Write a finding's triage decision, keeping every field the caller does not name.

    `note_append` extends the note with one sentence unless it is already there. Taken here because this
    is where the current note is already read: computed by a caller, the row was read twice for one
    write, by two owners, and the second read is the one that decides what is kept.
    """
    current = triage_models_mod.TriageDecision.from_db_row(
        c.execute(f"SELECT {_DECISION_COLUMNS} FROM triage WHERE finding_id=?", (fid,)).fetchone()  # noqa: S608
    )
    note = kw.get("note", current.note) or ""
    addition = kw.get("note_append", "")
    if addition and addition not in note:
        note = (note + "; " + addition) if note else addition
    c.execute(
        "INSERT OR REPLACE INTO triage "
        "(finding_id, status, jira, dup_of, note, updated_by, updated_at) VALUES (?,?,?,?,?,?,?)",
        (
            fid,
            kw.get("status", current.status),
            kw.get("jira", current.jira),
            kw.get("dup_of", current.dup_of),
            note,
            by,
            kernel_mod.now_utc_z(),
        ),
    )
    c.commit()


def triage_export(c, *, reports_dir):
    statuses = [
        triage_models_mod.TriageStatus.from_db_row(row)
        for row in c.execute("SELECT key,label,color,ord,open,kind FROM triage_statuses ORDER BY ord")
    ]
    triage_decisions = {
        row[0]: triage_models_mod.TriageDecision.from_db_row(row[1:]).model_dump(mode="json")
        for row in c.execute(f"SELECT finding_id, {_DECISION_COLUMNS} FROM triage")  # noqa: S608
    }
    path = board_export_path(reports_dir)
    report_tree.write(
        path,
        json.dumps(
            {
                "statuses": [status.model_dump(mode="json") for status in statuses],
                "triage": triage_decisions,
            },
            indent=2,
        ),
    )
    return path


def triage_import(c, *, reports_dir):
    path = board_export_path(reports_dir)
    if not os.path.exists(path):
        print("no triage.json to import")
        return
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    for row in data.get("statuses", []):
        status = triage_models_mod.TriageStatus.model_validate(row)
        add_status(
            c,
            key=status.key,
            label=status.label,
            color=status.color,
            order_index=status.ord,
            is_open=status.open,
            kind=status.kind,
        )
    # Imported legacy keys reopen the one-shot carry so the next refresh can reconcile them.
    #
    # Only when the import actually brought one the board cannot place: `export | import` is the routine
    # reconcile, and re-opening on every one of those would re-enter the window this migration's collision
    # guard erodes in, for a file whose every uid is already a live finding.
    imported = data.get("triage", {})
    if any(not c.execute("SELECT 1 FROM triage_findings WHERE finding_uid=?", (fid,)).fetchone() for fid in imported):
        reopen_migration(c, DISPOSITION_CARRY)
    for fid, row in imported.items():
        decision = triage_models_mod.TriageDecision.model_validate(row)
        c.execute(
            "INSERT OR REPLACE INTO triage "
            "(finding_id, status, jira, dup_of, note, updated_by, updated_at) VALUES (?,?,?,?,?,?,?)",
            (
                fid,
                decision.status,
                decision.jira,
                decision.dup_of,
                decision.note,
                decision.updated_by,
                decision.updated_at,
            ),
        )
    c.commit()


def triage_runs(c, *, runs_dir, reports_dir, load_spec):
    triage_runs_payload = []
    rows = c.execute("SELECT run_id,run_date,stand,run_type,target FROM runs ORDER BY run_date DESC, run_id DESC")
    for run_id, run_date, stand, run_type, target in rows:
        coverage_by_status = {
            status: count
            for status, count in c.execute(
                f"SELECT {AUDITED_STATUS_SQL},COUNT(*) FROM check_results WHERE run_id=? "
                f"AND {NOT_DERIVED_VERDICT_SQL} GROUP BY 1",
                (run_id,),
            )
        }
        run_report_dir = report_tree.run_bundle_dir(reports_dir, run_id)

        def run_artifact_link(filename, run_report_dir=run_report_dir, run_id=run_id):
            if not os.path.exists(os.path.join(run_report_dir, filename)):
                return ""
            return "_runs/" + run_id + "/" + filename

        triage_runs_payload.append(
            triage_models_mod.TriageRun(
                run_id=run_id,
                date=run_date or "",
                stand=stand or "",
                run_type=run_type or "",
                target=target or "",
                program=targets_mod.program_for_run(
                    run_id,
                    load_spec=load_spec,
                    runs_dir=runs_dir,
                    target_names=(target or "",),
                    default="misc",
                ),
                vuln=coverage_by_status.get(VerdictStatus.VULN, 0),
                safe=coverage_by_status.get(VerdictStatus.SAFE, 0),
                nottested=coverage_by_status.get(VerdictStatus.NOT_TESTED, 0),
                unverified=coverage_by_status.get(UNVERIFIED_STATUS, 0),
                inconclusive=coverage_by_status.get(VerdictStatus.INCONCLUSIVE, 0),
                report=run_artifact_link("index.html"),
                verdicts=run_artifact_link("VERDICT-EVIDENCE.html"),
                change=run_artifact_link("CHANGE-REPORT.html"),
                archive=run_artifact_link(run_id + ".zip"),
            )
        )
    return [row.model_dump(mode="json") for row in triage_runs_payload]


def triage_board_html(c, *, layout, load_spec, edit=False, user=""):
    statuses = [
        triage_models_mod.TriageStatus.from_db_row(row)
        for row in c.execute("SELECT key,label,color,ord,open,kind FROM triage_statuses ORDER BY ord")
    ]
    # `</` is escaped rather than the whole payload: this lands inside a `<script>` body, where a
    # literal `</` ends script-data parsing wherever it appears and blanks the board.
    payload = json.dumps(
        triage_models_mod.TriageBoardPayload(
            statuses=statuses,
            findings=[
                triage_models_mod.TriageFinding(**row)
                for row in triage_rows(c, runs_dir=layout.runs_dir, reports_dir=layout.reports_dir, load_spec=load_spec)
            ],
            runs=[
                triage_models_mod.TriageRun(**row)
                for row in triage_runs(c, runs_dir=layout.runs_dir, reports_dir=layout.reports_dir, load_spec=load_spec)
            ],
            edit=bool(edit),
            user=user,
        ).model_dump(mode="json")
    ).replace("</", "<\\/")
    return templating_mod.render(layout.report_templates_dir, BOARD_TEMPLATE, payload=Markup(payload))


def triage_board_write(c, *, layout, load_spec):
    path = report_tree.board_page(layout.reports_dir)
    report_tree.write(path, triage_board_html(c, layout=layout, load_spec=load_spec, edit=False))
    return path
