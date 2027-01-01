"""Persist one validated, redacted agent-authored artifact where the run folder and the report tree say.

The durable half of the finding mutations: the curated and inconclusive sidecars with their reports,
and the two typed run artifacts the same commands write. `mutation_runtime` owns the CLI surface —
what a flag spells, what is printed, which exit code a refusal leaves by — and calls this; nothing
here parses an argument or decides an exit code, and a refusal leaves as `ValueError` for its caller
to name.

Named for what it holds rather than for findings alone: change analysis and reconnaissance are the
same act — validate a typed payload, redact it, write it once — and splitting them off by subject
would make two modules out of one responsibility. A *result* in this codebase is the verdict row, which
`check_publication` owns; what this holds is what an agent authored.
"""

from __future__ import annotations

import dataclasses
import os
from typing import NamedTuple

from dastlib import (
    finding_sidecar as finding_sidecar_mod,
    kernel as kernel_mod,
    report_tree,
    run_folder,
)
from dastlib.domain import (
    analysis_models as analysis_models_mod,
    artifact_models as artifact_models_mod,
    check_result_models as check_result_models_mod,
    finding_models as finding_models_mod,
)
from dastlib.domain.check_result_models import VerdictStatus
from dastlib.findings import check_publication as check_publication_mod
from dastlib.registry import targets as targets_mod
from dastlib.run import (
    lifecycle as lifecycle_mod,
    plan_persistence as plan_persistence_mod,
    production as production_mod,
)
from dastlib.triage import board as triage_mod


def _finding_output_components(layout, run_id, finding_payload, load_spec):
    reports_dir = layout.reports_dir
    # The run's own plan names the target ahead of the finding's `target`, which on a pool scenario
    # names the asset the finding is ON rather than the program it belongs to.
    plan = plan_persistence_mod.load_plan(layout.runs_dir, run_id)
    product_family = targets_mod.program_for_run(
        run_id,
        load_spec=load_spec,
        runs_dir=layout.runs_dir,
        target_names=(plan.target_name, str(finding_payload.target or "")),
        default="misc",
    )
    output_dir = report_tree.program_dir(reports_dir, product_family)
    base_name = report_tree.sidecar_base_name(run_id, finding_payload)
    return product_family, output_dir, base_name


def source_verdict(results, *, source_verdict_id, source_item, asset, target):
    """The canonical verdict a report was written up from, by its assigned identity or by its label.

    A finding names the exact asset it is on, while the verdict that registered it may have been
    recorded against the target as a whole. Both are tried, in that order, because the narrower
    address is the one that distinguishes two findings on one target. Taken field by field rather than
    as a finding, because a published report and a report still being written are two shapes of one
    address, and this question is asked of both.
    """
    if source_verdict_id:
        return results.select(verdict_id=source_verdict_id, item=source_item, target="")
    # `item` is a name, not an identity — two registered checks may hold the same one on one asset,
    # and both results are kept. So this lookup is a convenience for a report handed over without its
    # verdict; where the label names two, `select` raises and says to pass the identity instead.
    # Absorbing that would address the report by a name that is not unique, and the second such
    # report would replace the first.
    for candidate in (asset, target):
        source = results.select(verdict_id="", item=source_item, target=candidate)
        if source is not None:
            return source
    return None


def projected_source_verdict(results, *, source_verdict_id, source_item, asset, target):
    """`source_verdict` for a scan, where a label two checks share is skipped rather than refused.

    The tolerant half of one rule, declared beside the refusing one as
    `production_mod.projected_production_surface` is beside `production_surface_for_run`. A scan over candidates
    answers about every one of them, so an ambiguous label costs that candidate its answer; a
    publication writes under the name it resolves, so there the same label must refuse.
    """
    try:
        return source_verdict(
            results,
            source_verdict_id=source_verdict_id,
            source_item=source_item,
            asset=asset,
            target=target,
        )
    except ValueError:
        return None


def _source_verdict(results, finding):
    """`source_verdict` for a finding being written up, which names its target as `target`."""
    return source_verdict(
        results,
        source_verdict_id=finding.source_verdict_id,
        source_item=finding.source_item,
        asset=finding.asset,
        target=finding.target,
    )


def _published_prod_status(runs_dir, run_id, results, source, stated):
    """The production status a report is published with: the run's own answer, blank when no recorded verdict
    is behind the report. A run that names no production address measures nothing, so a report keeps the
    status it already states.
    """
    production = production_mod.production_surface_for_run(runs_dir, run_id)
    if not production:
        return stated
    if source is None:
        return ""
    return check_result_models_mod.reported_production_answer(results, source, production).status


def bind_finding_address(runs_dir, run_id, finding):
    """Only canonical verdicts supply report identity, and this is where a report takes its own.

    Settled before the report's address, because the address is derived from it:
    `report_tree.sidecar_base_name` carries the identity in the name and repair rebuilds that name
    from what is stored. Resolving it afterwards leaves the file and its own record naming two things.

    The address alone, so a lookup needs no production standing.
    """
    return _addressed(check_publication_mod.recorded_results(runs_dir, run_id), finding)


def _addressed(results, finding):
    """The address rule, over verdicts the caller has already read.

    Taken over the rows rather than the run so one publication reads the verdict file once: binding the
    address and binding the production standing are two steps of one act, and each reading for itself
    resolved the same verdict twice and gave a torn file two chances to refuse.
    """
    source = _source_verdict(results, finding)
    if finding.source_verdict_id and source is None:
        raise ValueError("report source verdict no longer exists")
    if source is None:
        return finding.model_copy(update={"finding_key": ""})
    # The deep link from a verdict to its report resolves on this identity, so the report carries the
    # one the canonical verdict already has. A sidecar without it is addressable only by its label,
    # which two independent checks may share.
    return finding.model_copy(update={
        "finding_key": source.finding_key,
        "source_verdict_id": source.identity,
    })


def bind_finding_identity(runs_dir, run_id, finding):
    """The report's address, and everything else its source verdict settles about it."""
    results = check_publication_mod.recorded_results(runs_dir, run_id)
    addressed = _addressed(results, finding)
    source = _source_verdict(results, addressed)
    answered = _published_prod_status(runs_dir, run_id, results, source, addressed.prod_status)
    settled = {"prod_status": answered}
    if source is not None:
        settled.update(addressed.graded(check_result_models_mod.reported_severity(
            results, source, production_mod.production_surface_for_run(runs_dir, run_id))))
        settled.update(addressed.taken_from(source))
    # A field the report leaves out stays out unless the run says something else about it.
    return addressed.model_copy(update={
        name: value for name, value in settled.items() if value != getattr(addressed, name)})


def staged_findings(runs_dir, run_id):
    """Every report-writer input the run folder holds, under the address publication would give it.

    One answer to "which file is this sidecar's source", read both by the repair matcher and by the
    destinations a repair is authorized against: derived separately, the two drifted and an
    authorization pointed at a file nobody wrote.

    Read through `finding_sidecar.read`, which decodes tolerantly, and NOT through the publication
    model: a staged payload the publication model refuses is the defect a repair exists to rewrite, so
    gating discovery on that validation would withhold the candidates that need repair, including
    inputs with a null or unrecognized `prod_status`.

    `program` is the run's report program, from the same owner the publisher and both consumers read.
    It is not the finding's `target`: a target's `product_family` is usually not its name, and on a pool
    scenario `target` names the asset the finding is ON — so a candidate addressed by it matched nothing.
    """
    program = targets_mod.program_for_run(run_id, runs_dir=runs_dir, default="")
    results = check_publication_mod.projected_recorded_results(runs_dir, run_id)
    staged = []
    for path in run_folder.staged_finding_candidates(runs_dir, run_id):
        stored = finding_sidecar_mod.read(path)
        source = projected_source_verdict(
            results,
            source_verdict_id=stored.source_verdict_id,
            source_item=stored.source_item,
            asset=stored.asset,
            target=stored.target_name,
        )
        # The identity publication would bind, or the one the file already claims when this run's
        # results no longer hold it. Neither is invented, and the second can only ever be matched
        # against a destination the authorization produced, which needs the verdict to resolve.
        identity = source.identity if source is not None else stored.source_verdict_id
        base = report_tree.finding_base_name(
            run_id,
            source_item=stored.source_item,
            title=stored.title,
            target=stored.target_name,
            asset=stored.asset,
            source_verdict_id=identity,
        )
        if stored.inconclusive:
            base = f"{base}{report_tree.INCONCLUSIVE_SUFFIX}"
        staged.append(dataclasses.replace(stored, base=base, program=program, source_verdict_id=identity))
    return tuple(staged)


class PublishedFinding(NamedTuple):
    """What a store owner published: where the sidecar went and the object it holds.

    The object, because a caller that announces the finding elsewhere — the tracker issue, the
    operator's line — announces the published object rather than the one it handed in.
    """

    path: str
    finding: object


def _publish_authored_report(
    finding,
    *,
    model,
    suffix,
    render,
    announce,
    run_id,
    layout,
    history_db,
    load_spec,
    redactor,
    expected_path,
):
    """Redact, bind, render and durably publish one authored report with its sidecar.

    One body for both report kinds, which differ in four values and in nothing else: the model that
    validates the payload, the suffix on the base name, the renderer, and the line the operator reads.
    """
    finding = model.model_validate(redactor.payload(finding.model_dump(by_alias=True, exclude_unset=True)))
    finding = bind_finding_identity(layout.runs_dir, run_id, finding)
    product_family, output_dir, base_name = _finding_output_components(layout, run_id, finding, load_spec)
    other_kind = f"{base_name}{'' if suffix else report_tree.INCONCLUSIVE_SUFFIX}"
    base_name = f"{base_name}{suffix}"
    os.makedirs(output_dir, exist_ok=True)
    finding_json_path = report_tree.finding_sidecar(layout.reports_dir, product_family, base_name)
    if expected_path and os.path.realpath(finding_json_path) != os.path.realpath(expected_path):
        raise ValueError(
            f"primary finding owner resolved {product_family}/{base_name}.json, "
            "which is not the destination this publication was asked for"
        )
    db_connection = history_db.connect()
    try:
        html = render(db_connection, run_id, finding, output_dir)
    finally:
        db_connection.close()
    # The page first: readers and a repeated publication take the sidecar as the report being complete.
    report_tree.write(report_tree.finding_report(layout.reports_dir, product_family, base_name), html)
    report_tree.write(finding_json_path, finding_sidecar_mod.published_text(finding))
    # A verdict has one report. One written before a ruling changed its status is of the other kind.
    report_tree.remove_finding(layout.reports_dir, product_family, other_kind)
    redactor.announce(f"{base_name}.json and its report")
    print(announce.format(program=product_family, base=base_name, directory=output_dir))
    return PublishedFinding(finding_json_path, finding)


def store_curated_finding(
    finding,
    *,
    run_id,
    layout,
    history_db,
    load_spec,
    render_finding,
    redactor,
    expected_path="",
):
    """Redact and publish one validated primary finding through the normal artifact owner."""
    return _publish_authored_report(
        finding,
        model=finding_models_mod.CuratedFinding,
        suffix="",
        render=render_finding,
        announce="curated finding -> {program}/{base}.html",
        run_id=run_id,
        layout=layout,
        history_db=history_db,
        load_spec=load_spec,
        redactor=redactor,
        expected_path=expected_path,
    )


def _related_ids_set(ids):
    return {str(value).strip().upper() for value in (ids or []) if str(value).strip()}


def _overlapping_reports(output_dir, run_id, base_name, finding):
    """This run's inconclusive reports whose `related_finding_ids` overlap this one's.

    A note only: id-overlap cannot tell a rollup that restates two filed findings from two distinct
    findings that cite each other, so a human confirms with `triage dup <fid> --of <fid>`.
    """
    new_ids = _related_ids_set(finding.related_finding_ids)
    if not new_ids:
        return []
    prefix = f"{run_id}_"
    overlaps = []
    for filename in sorted(os.listdir(output_dir)):
        if (
            filename == f"{base_name}.json"
            or not filename.endswith(f"{report_tree.INCONCLUSIVE_SUFFIX}.json")
            or not filename.startswith(prefix)
        ):
            continue
        sibling = kernel_mod.json_file_or_default(os.path.join(output_dir, filename), None)
        if not isinstance(sibling, dict):
            # Named, because the note this exists to raise is what an unreadable sibling costs: silence
            # here reads exactly like a sibling that shares no id, and nobody learns which it was.
            print(f"  warning: {filename} could not be read, so it was not compared for overlap")
            continue
        sibling_ids = _related_ids_set(sibling.get("related_finding_ids"))
        if sibling_ids and (new_ids & sibling_ids):
            overlaps.append(filename[: -len(".json")])
    return overlaps


def _flag_possible_overlap(
    output_dir, run_id, base_name, finding, *, history_db, refresh_board, export_board, write_board
):
    if not all(callable(step) for step in (refresh_board, export_board, write_board)):
        return
    overlaps = _overlapping_reports(output_dir, run_id, base_name, finding)
    if not overlaps:
        return
    db_connection = history_db.connect()
    try:
        refresh_board(db_connection)
        new_fid = triage_mod.finding_uid_for_report_path(db_connection, f"{base_name}.html")
        if not new_fid:
            return
        for sibling_base in overlaps:
            sibling_fid = triage_mod.finding_uid_for_report_path(db_connection, f"{sibling_base}.html")
            if not sibling_fid or sibling_fid == new_fid:
                continue
            triage_mod.triage_set(
                db_connection,
                new_fid,
                by="dast-report-writer",
                note_append=(
                    f"possible overlap (shared related_finding_ids) with {sibling_base}"
                    " — confirm before marking duplicate"
                ),
            )
            triage_mod.triage_set(
                db_connection,
                sibling_fid,
                by="dast-report-writer",
                note_append=(
                    f"possible overlap (shared related_finding_ids) with {base_name}"
                    " — confirm before marking duplicate"
                ),
            )
        export_board(db_connection)
        write_board(db_connection)
        print(f"flagged possible overlap for human review: {base_name} <-> {', '.join(overlaps)}")
    finally:
        db_connection.close()


def store_inconclusive_finding(
    finding,
    *,
    run_id,
    layout,
    history_db,
    load_spec,
    render_inconclusive_finding,
    redactor,
    refresh_board=None,
    export_board=None,
    write_board=None,
    expected_path="",
):
    """Redact and publish one validated inconclusive finding through its normal owner.

    The three board callables are the triage side of the duplicate-overlap note, and a caller that
    holds no board omits them: the note is attached to a board row, so without one there is nothing to
    attach it to and the scan is skipped rather than performed into silence.
    """
    published = _publish_authored_report(
        finding,
        model=finding_models_mod.InconclusiveFinding,
        suffix=report_tree.INCONCLUSIVE_SUFFIX,
        render=render_inconclusive_finding,
        announce="inconclusive finding rendered: {base} -> {directory}",
        run_id=run_id,
        layout=layout,
        history_db=history_db,
        load_spec=load_spec,
        redactor=redactor,
        expected_path=expected_path,
    )
    # Read off where the sidecar actually landed rather than resolved again: the address is settled by
    # the publication above, and asking for it twice re-reads the plan and invites the two to disagree.
    _flag_possible_overlap(
        os.path.dirname(published.path),
        run_id,
        os.path.basename(published.path).removesuffix(".json"),
        published.finding,
        history_db=history_db,
        refresh_board=refresh_board,
        export_board=export_board,
        write_board=write_board,
    )
    return published


def store_finding(finding, *, render_finding, render_inconclusive_finding, board=None, **publication):
    """Publish one validated finding through the owner of its kind.

    `board` holds the callables `store_inconclusive_finding` attaches its duplicate-overlap note through.
    """
    if isinstance(finding, finding_models_mod.InconclusiveFinding):
        return store_inconclusive_finding(
            finding, render_inconclusive_finding=render_inconclusive_finding, **(board or {}), **publication
        )
    return store_curated_finding(finding, render_finding=render_finding, **publication)


def republish_production_status(run_id, check_record, *, layout, **publication):
    """Publish again each report whose production status or severity the re-test `check_record` changed.

    The published finding is what the board and the export read, so a re-test recorded after the report reaches
    them only through its publication. Returns what was published.
    """
    results = check_publication_mod.recorded_results(layout.runs_dir, run_id)
    stored = finding_sidecar_mod.for_run(layout.reports_dir, run_id)
    republished = []
    re_tested = results.re_tested_by(check_record.check_id, check_record.item)
    speaks_for_it = {row.identity: row for source in re_tested for row in (source, *results.reported_in(source))}
    for source in speaks_for_it.values():
        for report in finding_sidecar_mod.for_result_identity(
            stored, item=source.item, target=source.target, verdict_id=source.identity, results=results,
        ):
            if report.inconclusive != (source.status == VerdictStatus.INCONCLUSIVE):
                continue  # written before a ruling changed the verdict; its next report replaces it
            shape = finding_models_mod.FINDING_BY_KIND[
                finding_models_mod.ReportKind.INCONCLUSIVE if report.inconclusive
                else finding_models_mod.ReportKind.CURATED]
            finding = shape.model_validate(kernel_mod.json_file_or_default(report.path, None))
            if bind_finding_identity(layout.runs_dir, run_id, finding) != finding:
                republished.append(
                    store_finding(finding, run_id=run_id, layout=layout, expected_path=report.path, **publication)
                )
    return tuple(republished)


def replaced_reports(run_id, results, up_to_date, *, layout):
    """The stored reports this run no longer stands behind, to be taken out of the report tree.

    A cleared verdict has none, and one whose finding other reports carry has none once each of those is among
    `up_to_date`, the verdicts whose reports are written from everything they now carry. Until then its own
    report is the only one that states the finding. Every reader lists what the tree holds, so a report left there
    would be shown. The other kind of one verdict's report is removed where its new one is written. Each names its
    verdict, also where its own payload does not.
    """
    replaced_by = {row.identity: {holder.identity for holder in results.reported_in(row)}
                   for row in results.source_verdicts().rows}
    replaced_rows = [
        row for row in results.source_verdicts().rows
        if (row.status == VerdictStatus.SAFE if not replaced_by[row.identity]
            else row.identity not in replaced_by[row.identity] and replaced_by[row.identity] <= up_to_date)
    ]
    stored = finding_sidecar_mod.for_run(layout.reports_dir, run_id) if replaced_rows else ()
    replaced = []
    for row in replaced_rows:
        replaced.extend(dataclasses.replace(report, source_verdict_id=row.identity)
                        for report in finding_sidecar_mod.for_result_identity(
            stored, item=row.item, target=row.target, verdict_id=row.identity, results=results,
        ))
    return tuple(replaced)


def store_change_analysis(runs_dir, run_id, payload, *, redactor):
    """Validate, redact and idempotently publish one change analysis."""
    analysis = analysis_models_mod.ChangeAnalysis.model_validate(redactor.payload(payload))
    # Through the lifecycle owner, so the write leaves no truncate-before-write window: this artifact
    # is what `plan_state._change_driven_rows` reads to materialise every `CHG-` row of the plan, and a
    # torn read there either plans no change-driven work and says why nowhere, or raises in plan-build.
    lifecycle_mod.atomic_store(
        run_folder.change_analysis_file(runs_dir, run_id),
        analysis.model_dump(by_alias=True, exclude_unset=True),
    )
    return analysis


def store_recon(runs_dir, run_id, payload, *, redactor):
    """Validate, redact and idempotently publish one reconnaissance artifact."""
    artifact = artifact_models_mod.ReconArtifact.model_validate(redactor.payload(payload))
    shortfall = artifact.research_shortfall()
    if shortfall:
        raise ValueError(shortfall)
    path = run_folder.recon_file(runs_dir, run_id)
    lifecycle_mod.atomic_store(path, artifact.model_dump(by_alias=True, exclude_unset=True))
    return artifact
