"""Publication of what a late-phase repair session authored.

A repair writes candidates in its staging directory (`repair_staging`). This module validates them and publishes
the accepted ones; it never treats a write in staging as an accepted run artifact.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from dataclasses import dataclass

from pydantic import ValidationError

from dastlib import (
    authored_files,
    finding_sidecar as finding_sidecar_mod,
    kernel as kernel_mod,
    report_tree,
    run_folder,
)
from dastlib.domain import (
    analysis_models as analysis_models_mod,
    finding_models as finding_models_mod,
    workflow_models as workflow_models_mod,
)
from dastlib.domain.workflow_models import ABSENT_DESTINATION, JobStatus, WorkflowOperation
from dastlib.findings import (
    authored_artifact_store as artifact_store_mod,
    check_publication as check_publication_mod,
)
from dastlib.registry import targets as targets_mod
from dastlib.run import lifecycle as lifecycle_mod, repair_staging as repair_staging_mod

_PRIMARY_FINDING_DESTINATION = re.compile(
    r"finding-reports/([A-Za-z0-9][A-Za-z0-9._-]{0,127})/"
    r"([A-Za-z0-9][A-Za-z0-9._-]{0,255}\.json)"
)
_MAX_CANDIDATE_BYTES = 10 * 1024 * 1024
_DIFF_CHARS = 4_000
_REPAIRABLE_PRIMARY_FIELDS = frozenset(
    {
        "cwe",
        "vulnerability_ids",
        "endpoints",
        "param",
        "payload",
        "service",
        "component_name",
        "component_version",
    }
)

RepairPublicationError = workflow_models_mod.RepairResultInvalid


def _sha256(path: str) -> str:
    with open(path, "rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _destination_hash(path: str) -> str:
    """A destination's content hash, or `ABSENT_DESTINATION` for one that does not exist yet."""
    return _sha256(path) if os.path.isfile(path) else ABSENT_DESTINATION


def _json_object(path: str) -> tuple[dict, str]:
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        payload = json.loads(text)
    except (OSError, UnicodeError, ValueError) as error:
        raise RepairPublicationError(f"candidate is not complete UTF-8 JSON: {error}") from error
    if not isinstance(payload, dict):
        raise RepairPublicationError("candidate JSON must be an object")
    return payload, text


RepairPublication = workflow_models_mod.RepairPublication
CommittedPublication = workflow_models_mod.CommittedPublication
RepairCommit = workflow_models_mod.RepairCommit


def validate_result_manifest(result) -> tuple[RepairPublication, ...]:
    """Validate the agent-to-engine half of repair publication before the job may settle."""
    return workflow_models_mod.validate_repair_publications(result)


def validate_staged_candidates(store, run_id, job, result) -> tuple[RepairPublication, ...]:
    """Resolve every declared candidate inside the owned staging boundary without publishing it."""
    manifest = validate_result_manifest(result)
    stage = repair_staging_mod.secure_staging_dir(
        store.runs_dir, run_id, job.job_id, job.session_attempts.start, create=False)
    for publication in manifest:
        candidate = _inside_regular_file(stage, publication.staged_path)
        _json_object(candidate)
        _destination(store, run_id, publication.destination)
    return manifest


def _destination(store, run_id: str, relative: str) -> str:
    if relative == run_folder.DECISIONS_FILE:
        return run_folder.decisions_file(store.runs_dir, run_id)
    primary = _PRIMARY_FINDING_DESTINATION.fullmatch(relative)
    if primary and store.reports_dir:
        return report_tree.finding_sidecar(
            store.reports_dir,
            primary.group(1),
            primary.group(2).removesuffix(".json"),
        )
    raise RepairPublicationError(
        "repair may publish only an engine-authorized primary finding sidecar or decisions.json"
    )


def _record_commit(store, run_id, job, publications) -> RepairCommit:
    return store._record_repair_commit(
        run_id, job.job_id,
        RepairCommit(version=1, committed_at=kernel_mod.now_iso(), publications=tuple(publications)))


def _announce_commit(store, run_id, job, committed: RepairCommit) -> None:
    changes = ", ".join(
        f"{row.destination} {row.before_sha256[:12]}->{row.after_sha256[:12]}" for row in committed.publications)
    store.record_event(
        run_id,
        WorkflowOperation.REPAIR_PUBLISHED,
        f"repair {job.job_id} published {changes}",
        phase=job.phase,
        once=True,
    )


def _commit_decision_repair(store, run_id, job, row, stage, redactor):
    candidate = _inside_regular_file(stage, row.staged_path)
    destination = _destination(store, run_id, row.destination)
    payload, _candidate_text = _json_object(candidate)
    if redactor is None or not callable(getattr(redactor, "payload", None)):
        raise RepairPublicationError("repair publication requires the project payload redactor")
    traces = analysis_models_mod.DecisionTraceSet.from_dict(redactor.payload(payload))
    normalized = traces.to_dict()
    current = analysis_models_mod.DecisionTraceSet.from_dict(kernel_mod.json_file_or_default(destination, {}))
    current_payload = current.to_dict()
    required = tuple(row for row in getattr(job, "repair_decision_keys", ()) if row.key and row.item)
    if not required:
        raise RepairPublicationError("decision repair has no engine-authorized trace identities")
    # Judged per key, because publication is per key: `store_decision_trace` merges the authorized
    # identities and cannot remove, so a trace the candidate omits is untouched. What must hold is that
    # a trace it carries without authorization arrives unchanged.
    authorized = {str(identity.key) for identity in required}
    unauthorized_edit = next(
        (
            key
            for key, value in normalized.items()
            if key not in authorized and key in current_payload and current_payload[key] != value
        ),
        "",
    )
    if unauthorized_edit:
        raise RepairPublicationError(f"decision repair may not change the unauthorized trace {unauthorized_edit!r}")
    for identity in required:
        trace = traces.get(str(identity.key))
        if trace is None or not trace.is_adequate_for_finding():
            raise RepairPublicationError(f"decision repair did not supply an adequate trace for {identity.key!r}")
    before_hash = _destination_hash(destination)
    before_text = kernel_mod.read_text(destination) if before_hash != ABSENT_DESTINATION else ""
    with lifecycle_mod.transaction(store.runs_dir, run_id):
        for identity in required:
            check_publication_mod.store_decision_trace(
                store.runs_dir,
                run_id,
                target=str(identity.target or ""),
                item=str(identity.item),
                key=str(identity.key),
                trace=traces.get(str(identity.key)),
                redactor=redactor,
            )
        committed = _record_commit(store, run_id, job, [
            CommittedPublication(
                destination=row.destination,
                before_sha256=before_hash,
                after_sha256=_sha256(destination),
                diff=_bounded_diff(before_text, kernel_mod.read_text(destination), redactor),
                reason=row.reason,
            )
        ])
    _announce_commit(store, run_id, job, committed)
    shutil.rmtree(stage, ignore_errors=True)
    return committed


def _inside_regular_file(root: str, relative: str) -> str:
    try:
        candidate = authored_files.regular_file_inside(root, os.path.join(root, *relative.split("/")))
        size = os.path.getsize(candidate)
    except (OSError, ValueError) as error:
        raise RepairPublicationError(f"staged candidate refused: {error}") from error
    if size > _MAX_CANDIDATE_BYTES:
        raise RepairPublicationError("staged candidate must be no larger than 10 MiB")
    return candidate


def _primary_finding(payload: dict):
    try:
        finding = (
            finding_models_mod.InconclusiveFinding.model_validate(payload)
            if "severity_estimate" in payload
            else finding_models_mod.CuratedFinding.model_validate(payload)
        )
    except (TypeError, ValueError) as error:
        raise RepairPublicationError(f"primary finding candidate is invalid: {error}") from error
    errors = finding_models_mod.integration_signal_errors(finding) + finding_models_mod.authored_vocabulary_errors(
        finding
    )
    if errors:
        raise RepairPublicationError(f"primary finding candidate is invalid: {list(errors)}")
    return finding


def _primary_finding_without_integration_validation(payload: dict):
    model = (
        finding_models_mod.InconclusiveFinding if "severity_estimate" in payload else finding_models_mod.CuratedFinding
    )
    try:
        return model.model_validate(payload)
    except (TypeError, ValueError) as error:
        raise RepairPublicationError(f"authoritative primary finding is invalid: {error}") from error


def _immutable_primary_projection(payload: dict) -> tuple[type, dict]:
    finding = _primary_finding_without_integration_validation(payload)
    projection = finding.model_dump(
        by_alias=True,
        exclude=_REPAIRABLE_PRIMARY_FIELDS,
    )
    return type(finding), projection


def _raw_primary_source(
    runs_dir: str,
    run_id: str,
    finding,
    *,
    redactor,
) -> dict:
    """Find the one report-writer input when initial primary publication never succeeded."""
    prefix = "_inconclusive_" if isinstance(finding, finding_models_mod.InconclusiveFinding) else "_finding_"
    matches = []
    for path in _staged_candidate_paths(runs_dir, run_id, prefixes=(prefix,)):
        try:
            payload, _text = _json_object(path)
        except RepairPublicationError:
            continue
        payload = redactor.payload(payload)
        if (
            str(payload.get("target") or "") == str(finding.target or "")
            and str(payload.get("source_item") or "") == str(finding.source_item or "")
            and str(payload.get("asset") or "") == str(finding.asset or "")
        ):
            matches.append(payload)
    if len(matches) != 1:
        raise RepairPublicationError("missing primary sidecar requires exactly one matching report-writer source")
    return matches[0]


def _staged_candidate_paths(runs_dir, run_id, *, prefixes=run_folder.STAGED_FINDING_PREFIXES):
    try:
        return run_folder.staged_finding_candidates(runs_dir, run_id, prefixes=prefixes)
    except OSError as error:
        raise RepairPublicationError("primary finding source directory is unavailable") from error


def authoritative_primary_source_path(
    runs_dir: str,
    run_id: str,
    reports_dir: str,
    relative: str,
) -> str:
    """Resolve the exact existing sidecar or unique raw report input for a repair packet."""
    match = _PRIMARY_FINDING_DESTINATION.fullmatch(relative)
    if match is None:
        raise RepairPublicationError("repair source is not a primary finding destination")
    destination = report_tree.finding_sidecar(
        reports_dir,
        match.group(1),
        match.group(2).removesuffix(".json"),
    )
    if os.path.isfile(destination):
        return destination

    expected_name = match.group(2)
    try:
        staged = artifact_store_mod.staged_findings(runs_dir, run_id)
    except OSError as error:
        raise RepairPublicationError("primary finding source directory is unavailable") from error
    matches = [
        candidate.path
        for candidate in staged
        if candidate.program == match.group(1) and f"{candidate.base}.json" == expected_name
    ]
    if len(matches) != 1:
        raise RepairPublicationError("missing primary sidecar requires exactly one matching report-writer source")
    return matches[0]


def _primary_owner_and_destination(relative, finding, jobs, run_id):
    source_item = str(finding.source_item or "")
    asset = str(finding.asset or "")
    if not source_item or not asset:
        raise RepairPublicationError("primary finding repair requires exact source_item and asset")
    owners = [
        job
        for job in jobs
        if getattr(job, "queue_name", "") == workflow_models_mod.DerivedQueueName.REPORT
        and list(getattr(job, "inputs", ())) == [source_item]
        and list(getattr(job, "scope", ())) == [asset]
        and (not finding.source_verdict_id or job.source_verdict_id == finding.source_verdict_id)
    ]
    if len(owners) != 1:
        raise RepairPublicationError("primary finding identity does not name exactly one report job")
    # Which file this repair may write is the engine's own answer, carried on the job as
    # `repair_destinations` and enforced where the result is accepted. This checks only that the
    # destination is shaped like a report path; deriving the name again here would be a second
    # answer to a question the job already carries.
    if _PRIMARY_FINDING_DESTINATION.fullmatch(relative) is None:
        raise RepairPublicationError("primary finding destination is not a report path")
    return source_item, asset


def _previous_primary(destination, *, runs_dir, run_id, finding, redactor):
    if not os.path.exists(destination):
        return _raw_primary_source(runs_dir, run_id, finding, redactor=redactor)
    try:
        with open(destination, encoding="utf-8") as handle:
            previous = json.load(handle)
    except (OSError, UnicodeError, ValueError) as error:
        raise RepairPublicationError("primary finding destination is not readable complete JSON") from error
    if not isinstance(previous, dict):
        raise RepairPublicationError("primary finding destination is not a JSON object")
    return redactor.payload(previous)


def _primary_identity(
    relative: str,
    destination: str,
    finding,
    jobs,
    run_id: str,
    *,
    expected_target: str,
    runs_dir: str,
    redactor,
) -> None:
    source_item, asset = _primary_owner_and_destination(relative, finding, jobs, run_id)
    if not expected_target or str(finding.target or "") != expected_target:
        raise RepairPublicationError("primary finding target does not match the run's resolved target")
    previous = _previous_primary(
        destination,
        runs_dir=runs_dir,
        run_id=run_id,
        finding=finding,
        redactor=redactor,
    )
    if (
        str(previous.get("source_item") or "") != source_item
        or str(previous.get("asset") or "") != asset
        or str(previous.get("target") or "") != str(finding.target or "")
    ):
        raise RepairPublicationError("repair may not change primary finding target, source_item or asset")
    previous_type, previous_immutable = _immutable_primary_projection(previous)
    candidate_type, candidate_immutable = _immutable_primary_projection(
        finding.model_dump(by_alias=True, exclude_unset=True)
    )
    if previous_type is not candidate_type or previous_immutable != candidate_immutable:
        raise RepairPublicationError(
            "repair may change only structured integration fields; finding conclusions and evidence are immutable"
        )


def _bounded_diff(before: str, after: str, redactor) -> str:
    diff = kernel_mod.text_diff(before, after, before_name="before", after_name="after")
    safe = redactor(diff) if callable(redactor) else diff
    return safe[:_DIFF_CHARS]


@dataclass(frozen=True)
class PreparedRepairPublication:
    publication: RepairPublication
    destination: str
    finding: object
    after_text: str
    before_sha256: str
    after_sha256: str
    before_text: str


@dataclass(frozen=True)
class RepairCommitState:
    ledger: object
    job: object
    manifest: tuple[RepairPublication, ...]
    committed: RepairCommit | None


def _load_repair_commit_state(store, run_id, job_id, attempt):
    ledger = store.ledger(run_id)
    job = next((row for row in ledger.jobs if row.job_id == job_id), None)
    if (
        job is None
        or job.status not in {JobStatus.PUBLICATION_PENDING, JobStatus.COMPLETED}
        or getattr(job, "repair_scope", "") != workflow_models_mod.REPAIR_SCOPE
        or int(job.attempt) != int(attempt)
    ):
        raise RepairPublicationError("only the matching publication-pending repair attempt may be published")
    result_path = run_folder.run_file(store.runs_dir, run_id, *str(job.result_ref).split("/"))
    run_root = os.path.realpath(run_folder.run_dir(store.runs_dir, run_id))
    if os.path.commonpath((run_root, os.path.realpath(result_path))) != run_root:
        raise RepairPublicationError("repair result_ref escaped its run")
    result, _result_text = _json_object(result_path)
    if job.status == JobStatus.PUBLICATION_PENDING:
        if "repair_commit" in result:
            raise RepairPublicationError("publication-pending repair result contains a forged repair_commit")
        manifest, committed = validate_result_manifest(result), None
    else:
        try:
            settled = workflow_models_mod.JobSettlement.model_validate(result)
        except ValidationError as error:
            raise RepairPublicationError(f"completed repair result cannot be read: {error}") from error
        manifest, committed = tuple(settled.repair_publications or ()), settled.repair_commit
    authorized = {str(value) for value in getattr(job, "repair_destinations", ()) if value}
    if not authorized or {row.destination for row in manifest} != authorized:
        raise RepairPublicationError("repair manifest does not match its engine-authorized destinations")
    return RepairCommitState(ledger, job, manifest, committed)


def _completed_repair_commit(store, run_id, job_id, state):
    if state.job.status != JobStatus.COMPLETED:
        return None
    committed = state.committed
    if committed and {row.destination for row in committed.publications} == {row.destination for row in state.manifest}:
        _announce_commit(store, run_id, state.job, committed)
        return committed
    raise RepairPublicationError("completed repair result has no committed publication record")


def _prepare_primary_publications(
    store,
    run_id,
    manifest,
    stage,
    ledger,
    expected_target,
    redactor,
) -> tuple[PreparedRepairPublication, ...]:
    prepared = []
    for row in manifest:
        candidate = _inside_regular_file(stage, row.staged_path)
        destination = _destination(store, run_id, row.destination)
        parent = os.path.dirname(destination)
        allowed_root = os.path.realpath(store.reports_dir)
        if os.path.commonpath((allowed_root, os.path.realpath(parent))) != allowed_root:
            raise RepairPublicationError("repair destination escaped through a symlink")
        os.makedirs(parent, exist_ok=True)
        payload, _candidate_text = _json_object(candidate)
        if redactor is None or not callable(getattr(redactor, "payload", None)):
            raise RepairPublicationError("repair publication requires the project payload redactor")
        payload = redactor.payload(payload)
        finding = _primary_finding(payload)
        _primary_identity(
            row.destination,
            destination,
            finding,
            ledger.jobs,
            run_id,
            expected_target=expected_target,
            runs_dir=store.runs_dir,
            redactor=redactor,
        )
        # Identity is checked on the candidate as its author staged it; the bytes are measured after the
        # owner's own binding, because that owner binds again on the way to disk. Measuring the staged
        # candidate instead makes this ledger's hash and diff describe a file nobody wrote.
        try:
            # The disputes belong to the publication below, which binds again and reports them itself.
            finding = artifact_store_mod.bind_finding_identity(store.runs_dir, run_id, finding).finding
        except targets_mod.ArmedSpecUnreadable as unreadable:
            raise RepairPublicationError(
                f"this run's production standing cannot be read: {unreadable}") from unreadable
        except ValueError as error:
            raise RepairPublicationError(f"repair candidate has no resolvable finding identity: {error}") from error
        after_text = finding_sidecar_mod.published_text(finding)
        before_hash = _destination_hash(destination)
        after_hash = hashlib.sha256(after_text.encode("utf-8")).hexdigest()
        if before_hash != row.before_sha256 and before_hash != after_hash:
            raise RepairPublicationError(f"destination {row.destination!r} changed after the repair inspected it")
        before_text = kernel_mod.read_text(destination) if before_hash != ABSENT_DESTINATION else ""
        prepared.append(
            PreparedRepairPublication(
                row,
                destination,
                finding,
                after_text,
                before_hash,
                after_hash,
                before_text,
            )
        )
    return tuple(prepared)


def _publish_primary_publications(
    store,
    run_id,
    job,
    prepared,
    publish_primary,
    redactor,
) -> RepairCommit:
    publications = []
    with lifecycle_mod.transaction(store.runs_dir, run_id):
        for candidate in prepared:
            row = candidate.publication
            current_hash = _destination_hash(candidate.destination)
            if current_hash not in {row.before_sha256, candidate.after_sha256}:
                raise RepairPublicationError(f"destination {row.destination!r} changed before atomic publication")
            if not callable(publish_primary):
                raise RepairPublicationError("primary finding repair requires its host-side publication owner")
            try:
                published = publish_primary(run_id, candidate.finding, candidate.destination)
            except Exception as error:
                raise RepairPublicationError(f"primary finding owner could not publish the repair: {error}") from error
            if os.path.realpath(published) != os.path.realpath(candidate.destination):
                raise RepairPublicationError("artifact owner resolved a different destination")
            publications.append(
                CommittedPublication(
                    destination=row.destination,
                    before_sha256=candidate.before_sha256,
                    after_sha256=candidate.after_sha256,
                    diff=_bounded_diff(candidate.before_text, candidate.after_text, redactor),
                    reason=row.reason,
                )
            )
        return _record_commit(store, run_id, job, publications)


def commit_completed(
    store,
    run_id: str,
    job_id: str,
    attempt: int,
    *,
    redactor=None,
    publish_primary=None,
) -> RepairCommit:
    """Publish one validated repair attempt under the run lifecycle lock."""
    state = _load_repair_commit_state(store, run_id, job_id, attempt)
    if committed := _completed_repair_commit(store, run_id, job_id, state):
        return committed

    stage = repair_staging_mod.secure_staging_dir(
        store.runs_dir, run_id, job_id, state.job.session_attempts.start, create=False)
    if {row.destination for row in state.manifest} == {run_folder.DECISIONS_FILE}:
        if len(state.manifest) != 1:
            raise RepairPublicationError("decision repair accepts one decisions.json publication")
        return _commit_decision_repair(store, run_id, state.job, state.manifest[0], stage, redactor)
    resolved_target = kernel_mod.jload(
        run_folder.resolved_target_file(store.runs_dir, run_id),
        {},
    )
    expected_target = str(resolved_target.get("target_name") or "") if isinstance(resolved_target, dict) else ""
    prepared = _prepare_primary_publications(
        store,
        run_id,
        state.manifest,
        stage,
        state.ledger,
        expected_target,
        redactor,
    )
    committed = _publish_primary_publications(
        store,
        run_id,
        state.job,
        prepared,
        publish_primary,
        redactor,
    )
    _announce_commit(store, run_id, state.job, committed)
    shutil.rmtree(stage, ignore_errors=True)
    return committed


def record_terminal_diagnosis(store, run_id: str, job_id: str, attempt: int) -> dict:
    """Persist a failed repair's typed source/contract diagnosis through the operator-action owner."""
    from dastlib.run import operator_actions as operator_actions_mod

    ledger = store.ledger(run_id)
    job = next((row for row in ledger.jobs if row.job_id == job_id), None)
    if (
        job is None
        or job.status != JobStatus.FAILED
        or getattr(job, "repair_scope", "") != workflow_models_mod.REPAIR_SCOPE
        or int(job.attempt) != int(attempt)
    ):
        raise RepairPublicationError("only the matching failed repair attempt may record a diagnosis")
    error_path = run_folder.run_file(store.runs_dir, run_id, *str(job.error_ref).split("/"))
    run_root = os.path.realpath(run_folder.run_dir(store.runs_dir, run_id))
    if os.path.commonpath((run_root, os.path.realpath(error_path))) != run_root:
        raise RepairPublicationError("repair error_ref escaped its run")
    result, _text = _json_object(error_path)
    try:
        issue = workflow_models_mod.JobFailure.model_validate(result).repair_terminal_issue
    except ValidationError as error:
        raise RepairPublicationError(f"repair failure record is not a job failure: {error}") from error
    if issue is None:
        return {"recorded": False, "reason": "repair failure is retryable"}
    row = store.record_operator_issue(
        run_id,
        operator_actions_mod.OperatorAction(
            classification=issue.classification,
            impact=issue.impact,
            action_summary=issue.action,
            error=issue.error,
            phase=job.phase,
            stage="repair-diagnosis",
            job_id=job.job_id,
            evidence_refs=(job.error_ref,),
            authority_boundary=issue.authority_boundary,
        ),
        phase=job.phase,
    )
    stage = repair_staging_mod.staging_dir(store.runs_dir, run_id, job_id, job.session_attempts.start)
    shutil.rmtree(stage, ignore_errors=True)
    return {"recorded": True, "issue_id": row["issue_id"]}
