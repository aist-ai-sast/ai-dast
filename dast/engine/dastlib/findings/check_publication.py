"""Canonical check publication and decision-trace ownership."""

from __future__ import annotations

import os
from dataclasses import dataclass, replace

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import analysis_models as analysis_models_mod, check_result_models as check_result_models_mod
from dastlib.registry import targets as targets_mod
from dastlib.run import (
    activity_evidence as activity_evidence_mod,
    lifecycle as lifecycle_mod,
    plan_state as plan_state_mod,
)
from dastlib.workflow import result_identity as result_identity_mod


def decision_trace_key(target, item):
    """The key `set-decision` writes a trace under, and `decision` reads it back by.

    One derivation, because the two are a pair: a reader re-deriving this is a reader that returns "no
    trace" for a trace that exists the moment either side normalises a host the other does not.
    """
    return (target + "|" + item) if target else item


def recorded_results(runs_dir, run_id):
    """This run's recorded verdicts, refusing a results file that is present and unreadable.

    The one reader for every caller that writes or attests, declared beside the table this module owns.
    Spelled inline it was spelled nineteen ways across the engine, through four readers with two
    tolerances — and the tolerance a caller got was the one whoever wrote the line happened to pick
    rather than one anybody declared.

    `projected_recorded_results` is the other half. Which one a caller takes is the rule this codebase
    already applies to the armed spec: project where a scan must survive one torn file, refuse where the
    answer is written down. Read tolerantly here, a truncated file publishes a report whose deep link
    resolves to nothing, and names no cause.
    """
    return check_result_models_mod.RecordedCheckResults.from_list(
        kernel_mod.json_if_present(run_folder.check_results_file(runs_dir, run_id), [])
    )


def projected_recorded_results(runs_dir, run_id):
    """`recorded_results` for a scan, answering no verdicts for a file it cannot read.

    A destination scan answers about a whole run, so one unreadable artifact costs that answer rather
    than the dispatch. Nothing read through this half may be written down.
    """
    return check_result_models_mod.RecordedCheckResults.from_list(
        kernel_mod.json_file_or_default(run_folder.check_results_file(runs_dir, run_id), [])
    )


@dataclass(frozen=True)
class CheckPublication:
    record: check_result_models_mod.RecordedCheckResult
    results: check_result_models_mod.RecordedCheckResults
    superseded: tuple[check_result_models_mod.RecordedCheckResult, ...]
    same_item_elsewhere: tuple[check_result_models_mod.RecordedCheckResult, ...]
    finding_key: str


def refuse_unusable_cedes(check_record, recorded_results):
    """Every subject is ceded to another verdict this run recorded, and a wholly ceded one never leads back here.

    A `not-tested` owner claims nothing, so its subject would be left to no one. Two verdicts wholly ceded to
    each other would leave their finding with no report.
    """
    statuses = check_result_models_mod.VERDICT_STATUSES
    refused = []
    for verdict_id in (row.owner_verdict_id for row in check_record.ceded):
        other = recorded_results.select(verdict_id=verdict_id) if verdict_id else None
        if other is None or verdict_id == check_record.identity or other.status not in statuses:
            refused.append(verdict_id)
    if refused:
        raise ValueError(
            "`ceded` names an owner this run has not recorded as another verdict with status "
            + ", ".join(statuses) + ": " + ", ".join(refused)
        )
    pending = [row.owner_verdict_id for row in check_record.ceded] if check_record.wholly_ceded else []
    reached = set()
    while pending:
        verdict_id = pending.pop()
        if verdict_id == check_record.identity:
            raise ValueError(
                f"nothing would be left to report on verdict {check_record.identity}: every subject of it goes to "
                f"{', '.join(dict.fromkeys(row.owner_verdict_id for row in check_record.ceded))}, which in turn "
                "leaves everything to it. State what remains of one of them, or name the relation in one direction"
            )
        other = recorded_results.select(verdict_id=verdict_id) if verdict_id not in reached else None
        reached.add(verdict_id)
        if other is not None and other.wholly_ceded:
            pending.extend(row.owner_verdict_id for row in other.ceded)


def _validate_check_publication(runs_dir, run_id, check_record, *, redactor, load_json):
    check_record = check_result_models_mod.RecordedCheckResult.model_validate(check_record)
    check_record = check_result_models_mod.RecordedCheckResult.model_validate(
        redactor.payload(
            check_record.model_dump(
                mode="json", by_alias=True, exclude_unset=True, exclude={"publication", "verdict_id", "finding_key"}
            )
        )
    )
    check_id = str(check_record.check_id or "").strip()
    if not check_id:
        raise ValueError("check_id must be nonblank")
    check_results_path = run_folder.check_results_file(runs_dir, run_id)
    source = result_identity_mod.registered_check_source(runs_dir, run_id, check_id, load_json=load_json)
    if source is None:
        raise ValueError(f"check_id {check_id!r} does not name registered work")
    expected_assets = None
    recorded_results = check_result_models_mod.RecordedCheckResults.from_list(load_json(check_results_path, []))
    if check_result_models_mod.is_production_validation(check_id):
        production = targets_mod.production_surface_for_run(runs_dir, run_id)
        if not production:
            raise ValueError("PRODVAL requires a controlled-write production asset")
        # Judged by the verdicts it re-tests, because every reader finds a re-test from one of them.
        re_tested = recorded_results.re_tested_by(check_id, check_record.item)
        if not re_tested:
            recorded = ", ".join(repr(row.item) for row in recorded_results.re_tested_by(check_id)) or "none"
            raise ValueError(
                f"PRODVAL names no recorded verdict: its item must be the verdict's own; recorded for it: {recorded}"
            )
        elsewhere = tuple(row.target for row in re_tested if not production.holds(row.target))
        if not elsewhere:
            raise ValueError("PRODVAL source verdict is already on the production asset")
        expected_assets = tuple(filter(None, map(production.counterpart, elsewhere)))
        if not expected_assets:
            raise ValueError(
                "PRODVAL source asset has no address on the controlled-write tier, so no finding would read this "
                "verdict: " + "; ".join(kernel_mod.dedup_keep_order(map(production.unvalidated_reason, elsewhere)))
                + ". Where production does run it, declare its address in the target spec and test it in a new run"
            )
        # The status a client reads comes from this verdict at once, before any audit could take it back.
        fault = activity_evidence_mod.fault(
            check_result_models_mod.cited_evidence_seqs(check_record.evidence_seqs),
            activity_evidence_mod.citable(runs_dir, run_id),
        )
        if (fault and check_record.status in check_result_models_mod.VERDICT_STATUSES
                and not check_record.evidence_files.strip()):
            raise ValueError(
                f"PRODVAL '{check_record.status}' {fault} and names no evidence file; "
                "without either only `not-tested` can be recorded"
            )
    mismatch = result_identity_mod.registered_check_mismatch(
        source,
        asset=check_record.target,
        expected_assets=expected_assets,
    )
    if mismatch == result_identity_mod.RegisteredCheckMismatch.PURPOSE:
        raise ValueError(f"check_id {check_id!r} does not name check work")
    if mismatch == result_identity_mod.RegisteredCheckMismatch.TARGET:
        raise ValueError(f"target does not match registered work {check_id!r}")
    refuse_unusable_cedes(check_record, recorded_results)
    same_item_elsewhere = tuple(
        row for row in recorded_results.rows if row.item == check_record.item and row.target != check_record.target
    )
    superseded = tuple(recorded_results.replace(check_record))
    return CheckPublication(check_record, recorded_results, superseded, same_item_elsewhere,
                            result_identity_mod.finding_key(source, check_record.target))


def validate_check(runs_dir, run_id, check_record, *, redactor):
    """Validate a typed verdict against its registered work without publishing it."""
    return _validate_check_publication(
        runs_dir,
        run_id,
        check_record,
        redactor=redactor,
        load_json=kernel_mod.json_file_or_default,
    )


def record_check(
    runs_dir, run_id, check_record, *, redactor, decision=..., author="", attempt=0, expected_revision=None
):
    """Publish one typed verdict through the registration and plan owners used by the CLI."""
    record = check_result_models_mod.RecordedCheckResult.model_validate(check_record)
    decisions = None if decision is ... else {(record.check_id, record.target): decision}
    return record_checks(
        runs_dir,
        run_id,
        (record,),
        redactor=redactor,
        decisions=decisions,
        author=author,
        attempt=attempt,
        expected_revisions=(
            None if expected_revision is None else {(record.check_id, record.target): expected_revision}
        ),
    )[0]


def record_checks(
    runs_dir,
    run_id,
    check_records,
    *,
    redactor,
    decisions=None,
    author="",
    attempt=0,
    expected_revisions=None,
):
    """Commit verdicts, traces and revision history together; projections are recoverable."""
    check_results_path = run_folder.check_results_file(runs_dir, run_id)
    with lifecycle_mod.transaction(runs_dir, run_id):
        current = lifecycle_mod.load_json(check_results_path, [])
        _require_result_array(current)
        traces = decisions_held(runs_dir, run_id, current)
        check_records = tuple(check_result_models_mod.RecordedCheckResult.model_validate(row) for row in check_records)
        slots = {(row.check_id, row.target) for row in check_records}
        if decisions is not None and set(decisions) != slots:
            raise ValueError("decisions must cover exactly the published result slots")
        if expected_revisions is not None and set(expected_revisions) != slots:
            raise ValueError("expected revisions must cover exactly the published result slots")
        publications = []
        for check_record in check_records:

            def load_json(path, default, *, current_results=current):
                if os.path.realpath(path) == os.path.realpath(check_results_path):
                    return current_results
                return lifecycle_mod.load_json(path, default)

            publication = _validate_check_publication(
                runs_dir, run_id, check_record, redactor=redactor, load_json=load_json
            )
            previous = publication.superseded[0] if publication.superseded else None
            trace = traces.get(previous.identity) if previous is not None else None
            previous_decision = trace
            if decisions is not None:
                trace = _stored_trace(
                    decisions[(check_record.check_id, check_record.target)], redactor,
                )
            published = _revision(
                publication.record,
                previous,
                trace,
                previous_decision=previous_decision,
                author=author,
                attempt=attempt,
                finding_key=publication.finding_key,
            )
            current_revision = previous.revision if previous is not None else 0
            if (
                expected_revisions is not None
                and expected_revisions[(check_record.check_id, check_record.target)] != current_revision
                and published != previous
            ):
                raise check_result_models_mod.CheckResultRevisionConflict(
                    f"verdict {check_record.check_id!r} revision is {current_revision}; rebuild the assignment"
                )
            publication.results.replace(published)
            publication = replace(publication, record=published)
            publications.append(publication)
            current = publication.results.to_list()
        lifecycle_mod.atomic_store(check_results_path, current)
        _store_decisions_projection(runs_dir, run_id, current)
        for publication in publications:
            plan_state_mod.mark_row_done_by_check_id_unlocked(runs_dir, run_id, publication.record.check_id)

    return tuple(publications)


def _require_result_array(payload):
    if not isinstance(payload, list) or any(not isinstance(row, dict) for row in payload):
        raise lifecycle_mod.LifecycleArtifactInvalid("check_results.json must be a complete array of verdict objects")


def _stored_trace(trace, redactor):
    """`trace` as it is recorded: redacted, and authored unless it says it was derived."""
    if trace is None:
        return None
    parsed = analysis_models_mod.DecisionTrace.model_validate(trace)
    if not parsed.origin:
        parsed = parsed.model_copy(update={"origin": analysis_models_mod.ORIGIN_AUTHORED})
    return analysis_models_mod.DecisionTrace.model_validate(
        redactor.payload(parsed.model_dump(mode="json", by_alias=True, exclude_unset=True))
    )


def _revision(record, previous, decision, *, previous_decision=None, author="", attempt=0, finding_key=""):
    """Build one revision without trusting host-owned metadata in the proposed verdict."""
    models = check_result_models_mod
    verdict = models.RecordedCheckResult.model_validate(
        record.model_dump(mode="json", exclude_unset=True, exclude={"publication", "verdict_id", "finding_key"})
    )
    prior = models.PublishedCheckResult.model_validate(previous) if previous is not None else None
    metadata = prior.publication if prior is not None else None
    same_verdict = prior is not None and prior.verdict().model_dump() == verdict.model_dump()
    if same_verdict and metadata is not None and metadata.decision == decision:
        return prior
    history = list(metadata.history) if metadata is not None else []
    revision = metadata.revision + 1 if metadata is not None else 1
    if prior is not None and (metadata is not None or not same_verdict or decision != previous_decision):
        if metadata is None:
            revision = 2
        history.append(
            models.CheckResultRevision(
                revision=metadata.revision if metadata is not None else 1,
                verdict=prior.verdict(),
                decision=metadata.decision if metadata is not None else previous_decision,
                author=metadata.author if metadata is not None else prior.check_id,
                attempt=metadata.attempt if metadata is not None else 0,
            )
        )
    return models.PublishedCheckResult(
        **verdict.model_dump(mode="json", exclude_unset=True),
        verdict_id=(
            prior.identity if prior is not None else models.assigned_verdict_id(verdict.target, verdict.check_id)
        ),
        finding_key=(prior.finding_key or finding_key) if prior is not None else finding_key,
        publication=models.CheckResultPublication(
            revision=revision,
            decision=decision,
            author=author or verdict.check_id,
            attempt=attempt,
            history=tuple(history),
        ),
    )


def decisions_held(runs_dir, run_id, results):
    """Every trace this run holds, keyed by result identity, for a caller holding its verdicts.

    The same answer as `load_decisions` without re-reading the verdicts or re-entering the run's
    transaction, for a caller already inside it.
    """
    return analysis_models_mod.DecisionTraceSet.from_dict(
        decision_view(results, _stored_decisions(runs_dir, run_id, results))
    )


def _stored_decisions(runs_dir, run_id, results):
    """The standalone trace file. A broken one cannot be read as "no traces"."""
    try:
        return lifecycle_mod.load_json(run_folder.decisions_file(runs_dir, run_id), {})
    except lifecycle_mod.LifecycleArtifactInvalid:
        if results and all(row.get("publication") is not None for row in results):
            return {}
        raise


def decision_view(results, stored):
    """Project every trace under its result's identity, from the verdict that owns it.

    A verdict publishes its trace with itself. `stored` holds the two kinds that are not inside a
    verdict: one authored before its verdict existed, and one a run recorded under the
    `target|item` label the engine used before it assigned result identities.
    """
    traces = analysis_models_mod.DecisionTraceSet.from_dict(stored)
    for row in check_result_models_mod.RecordedCheckResults.from_list(results).rows:
        label = decision_trace_key(row.target, row.item)
        decision = (
            row.publication.decision if row.publication is not None
            else traces.get(row.identity) or traces.get(label)
        )
        traces.traces.pop(label, None)
        if decision is None:
            traces.traces.pop(row.identity, None)
        else:
            traces.set(row.identity, decision)
    return traces.to_dict()


def load_decisions(runs_dir, run_id):
    """Read every trace this run holds, keyed by result identity."""
    with lifecycle_mod.transaction(runs_dir, run_id):
        results = lifecycle_mod.load_json(run_folder.check_results_file(runs_dir, run_id), [])
        _require_result_array(results)
        return decision_view(results, _stored_decisions(runs_dir, run_id, results))


def findings_missing_decision(runs_dir, run_id):
    """The confirmed findings of a run with no authored decision trace that explains them.

    The one answer the between-wave guard and the audit both hold a run to.
    """
    with lifecycle_mod.transaction(runs_dir, run_id):
        results = recorded_results(runs_dir, run_id)
        traces = analysis_models_mod.DecisionTraceSet.from_dict(load_decisions(runs_dir, run_id))
    return tuple(
        row for row in results.rows
        if row.is_confirmed_finding
        and ((trace := traces.get(row.identity)) is None or not trace.is_adequate_for_finding())
    )


def _store_decisions_projection(runs_dir, run_id, results):
    lifecycle_mod.atomic_store(
        run_folder.decisions_file(runs_dir, run_id),
        decisions_held(runs_dir, run_id, results).to_dict(),
    )


def store_decision_view(runs_dir, run_id, decisions):
    """Publish a host-derived trace view, retaining verdict revision history in the canonical file."""
    traces = analysis_models_mod.DecisionTraceSet.from_dict(decisions)
    with lifecycle_mod.transaction(runs_dir, run_id):
        path = run_folder.check_results_file(runs_dir, run_id)
        current = lifecycle_mod.load_json(path, [])
        _require_result_array(current)
        results = check_result_models_mod.RecordedCheckResults.from_list(current)
        prior_traces = decisions_held(runs_dir, run_id, current)
        for index, previous in enumerate(results.rows):
            key = previous.identity
            candidate = traces.get(key)
            same_label = [row for row in results.rows if (row.target, row.item) == (previous.target, previous.item)]
            if candidate is None and len(same_label) == 1:
                candidate = traces.get(decision_trace_key(previous.target, previous.item))
            if candidate is not None:
                results.rows[index] = _revision(previous, previous, candidate, previous_decision=prior_traces.get(key))
        if results.to_list() != current:
            lifecycle_mod.atomic_store(path, results.to_list())
        lifecycle_mod.atomic_store(
            run_folder.decisions_file(runs_dir, run_id),
            decision_view(results.to_list(), traces.to_dict()),
        )


def store_decision_trace(runs_dir, run_id, *, target, item, trace, redactor, key=""):
    """Revise a verdict's trace atomically, or retain a trace awaiting its first verdict."""
    decisions_path = run_folder.decisions_file(runs_dir, run_id)
    legacy_key = decision_trace_key(target, item)
    decision_key = key or legacy_key
    validated = _stored_trace(trace, redactor)
    with lifecycle_mod.transaction(runs_dir, run_id):
        results_path = run_folder.check_results_file(runs_dir, run_id)
        current = lifecycle_mod.load_json(results_path, [])
        _require_result_array(current)
        results = check_result_models_mod.RecordedCheckResults.from_list(current)
        matching = [
            (index, row)
            for index, row in enumerate(results.rows)
            if row.target == target
            and (row.identity == decision_key or (decision_key == legacy_key and row.item == item))
        ]
        if key and not matching:
            raise ValueError("decision does not name an existing verdict on the assigned asset")
        if len(matching) > 1:
            raise ValueError("decision identity is ambiguous; select one registered verdict")
        if matching:
            index, previous = matching[0]
            prior_trace = decisions_held(runs_dir, run_id, current).get(previous.identity)
            results.rows[index] = _revision(previous, previous, validated, previous_decision=prior_trace)
            lifecycle_mod.atomic_store(results_path, results.to_list())
            _store_decisions_projection(runs_dir, run_id, results.to_list())
            return decision_key
        traces = analysis_models_mod.DecisionTraceSet.from_dict(lifecycle_mod.load_json(decisions_path, {}))
        traces.set(decision_key, validated)
        lifecycle_mod.atomic_store(decisions_path, traces.to_dict())
    return decision_key
