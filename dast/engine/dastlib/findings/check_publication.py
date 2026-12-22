"""Canonical check publication and decision-trace ownership."""

from __future__ import annotations

import os
from dataclasses import dataclass, replace

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import analysis_models as analysis_models_mod, check_result_models as check_result_models_mod
from dastlib.registry import targets as targets_mod
from dastlib.run import lifecycle as lifecycle_mod, plan_state as plan_state_mod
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


def _refuse_unrecorded_owners(check_record, recorded_results):
    """A ceded subject names its owner by another verdict this run recorded with a verdict status, as the
    `ceded` field states. An owner that is `not-tested` claims nothing, so the subject would be left to no one.
    """
    owners = check_result_models_mod.VERDICT_STATUSES
    refused = []
    for row in check_record.ceded:
        owner = recorded_results.select(verdict_id=row.owner_verdict_id) if row.owner_verdict_id else None
        if owner is None or row.owner_verdict_id == check_record.identity or owner.status not in owners:
            refused.append(row.owner_verdict_id)
    if refused:
        raise ValueError(
            "a ceded subject names an owner this run has not recorded as another verdict with status "
            + ", ".join(owners) + ": " + ", ".join(refused)
        )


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
        source_assets = tuple(str(value or "") for value in source.assets)
        source_is_already_production = any(production.holds(asset) for asset in source_assets) or any(
            row.item == check_record.item
            and production.holds(row.target)
            and not check_result_models_mod.is_derived_check_id(row.check_id)
            for row in recorded_results.rows
        )
        if source_is_already_production:
            raise ValueError("PRODVAL source verdict is already on the production asset")
        expected_assets = tuple(kernel_mod.dedup_keep_order(
            production.counterpart(asset) for asset in (source_assets or ("",))
        ))
        if not expected_assets:
            raise ValueError("PRODVAL source asset has no address on the controlled-write tier")
    mismatch = result_identity_mod.registered_check_mismatch(
        source,
        asset=check_record.target,
        expected_assets=expected_assets,
    )
    if mismatch == result_identity_mod.RegisteredCheckMismatch.PURPOSE:
        raise ValueError(f"check_id {check_id!r} does not name check work")
    if mismatch == result_identity_mod.RegisteredCheckMismatch.TARGET:
        raise ValueError(f"target does not match registered work {check_id!r}")
    _refuse_unrecorded_owners(check_record, recorded_results)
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
                trace = _redacted_trace(
                    decisions[(check_record.check_id, check_record.target)], redactor,
                    target=check_record.target, item=check_record.item,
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


def _settled_trace_prod_status(parsed, target, item):
    """The trace's production answer in the vocabulary's own spelling, or exactly as it was written.

    Called from both paths a trace reaches disk by — `_redacted_trace` for the CLI, an agent job's typed
    result and repair, and `store_decision_view` for a backfilled set — so one spelling reaches the triage
    board, which draws this field as a pill. A value the vocabulary does not contain is kept verbatim and
    named to the operator, never rewritten: no rule tells a verdict's grounds from its denial
    (`prod-vulnerable=no` means not vulnerable), and blanking it would erase a cross-validation an author
    performed. Every consumer treats an unreadable value as no claim.
    """
    written = str(parsed.prod_status or "")
    settled = analysis_models_mod.as_prod_status(written)
    if written and not analysis_models_mod.stated_prod_status(written):
        # Printed, not logged: the engine's root logger has the `null` target for every CLI invocation,
        # so stdout is the operator's channel.
        print(
            f"  warning: decision trace for {item!r} on {target!r}: prod_status {written.strip()!r} is "
            f"not one of {', '.join(analysis_models_mod.PROD_STATUSES)}, so no production verdict is "
            "published for it"
        )
    return parsed.model_copy(update={"prod_status": settled})


def _redacted_trace(trace, redactor, *, target="", item=""):
    if trace is None:
        return None
    parsed = _settled_trace_prod_status(
        analysis_models_mod.DecisionTrace.model_validate(trace), target, item
    )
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
                candidate = _settled_trace_prod_status(candidate, previous.target, previous.item)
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
    validated = _redacted_trace(trace, redactor, target=target, item=item)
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
