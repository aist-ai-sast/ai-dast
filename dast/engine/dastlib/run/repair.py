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
    resolved_target_models as resolved_target_models_mod,
    workflow_models as workflow_models_mod,
)
from dastlib.domain.domain_base import refused_fields
from dastlib.domain.workflow_models import ABSENT_DESTINATION, JobStatus, WorkflowOperation
from dastlib.findings import (
    aist_validation as aist_validation_mod,
    authored_artifact_store as artifact_store_mod,
    check_publication as check_publication_mod,
)
from dastlib.registry import targets as targets_mod
from dastlib.run import (
    lifecycle as lifecycle_mod,
    repair_staging as repair_staging_mod,
    session_sandbox as session_sandbox_mod,
)

_PRIMARY_FINDING_DESTINATION = re.compile(
    r"finding-reports/([A-Za-z0-9][A-Za-z0-9._-]{0,127})/"
    r"([A-Za-z0-9][A-Za-z0-9._-]{0,255}\.json)"
)
_MAX_CANDIDATE_BYTES = 10 * 1024 * 1024
_DIFF_CHARS = 4_000
#: The fields of a finding a repair may correct; every other one is a conclusion, its evidence or its
#: identity.
REPAIRABLE_PRIMARY_FIELDS = frozenset(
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


@dataclass(frozen=True)
class _Repair:
    """One repair attempt's staged candidates, as the owner of what they replace judges and publishes them."""

    store: object
    run_id: str
    job: object
    manifest: tuple[RepairPublication, ...]
    stage: str
    redactor: object

    def judge(self):
        """Refuse what could not be published; what is returned is ready to be."""
        raise NotImplementedError

    def publish(self, publish_primary) -> RepairCommit:
        raise NotImplementedError


class _DecisionRepair(_Repair):
    def judge(self):
        return _authorized_traces(self)

    def publish(self, publish_primary) -> RepairCommit:
        del publish_primary
        return _publish_decisions(self, *self.judge())


class _PrimaryRepair(_Repair):
    def judge(self):
        return _prepare_primary_publications(self)

    def publish(self, publish_primary) -> RepairCommit:
        return _publish_primary_publications(self, self.judge(), publish_primary)


def _repair_of(store, run_id, job, manifest, redactor) -> _Repair:
    if not callable(getattr(redactor, "payload", None)):
        raise RepairPublicationError("repair publication requires the project payload redactor")
    try:
        stage = repair_staging_mod.secure_staging_dir(
            store.runs_dir, run_id, job.job_id, job.session_attempts.start, create=False)
    except session_sandbox_mod.SandboxUnavailable as error:
        raise RepairPublicationError(str(error)) from error
    kind = _DecisionRepair if list(job.repair_destinations) == [run_folder.DECISIONS_FILE] else _PrimaryRepair
    return kind(store, run_id, job, tuple(manifest), stage, redactor)


def judge_handed_in(store, run_id, job, result, *, redactor) -> workflow_models_mod.SuccessfulRepairResult:
    """Judge a repair's answer as its publication will, while the session that wrote it can still answer."""
    repaired = workflow_models_mod.authorized_repair(job, result)
    _repair_of(store, run_id, job, repaired.repair_publications, redactor).judge()
    return repaired


def current_sha256(runs_dir: str, run_id: str, reports_dir: str, relative: str) -> str:
    """The hash a repair of this destination states as what it replaces."""
    return _destination_hash(_destination(runs_dir, run_id, reports_dir, relative))


def _destination(runs_dir: str, run_id: str, reports_dir: str, relative: str) -> str:
    if relative == run_folder.DECISIONS_FILE:
        return run_folder.decisions_file(runs_dir, run_id)
    program, base = _primary_address(relative)
    if not reports_dir:
        raise RepairPublicationError("a primary finding cannot be repaired without a report tree")
    return report_tree.finding_sidecar(reports_dir, program, base)


def _primary_address(relative: str) -> tuple[str, str]:
    """The program and base name of the finding report `relative` addresses."""
    match = _PRIMARY_FINDING_DESTINATION.fullmatch(relative)
    if match is None:
        raise RepairPublicationError(
            "repair may publish only an engine-authorized primary finding sidecar or decisions.json"
        )
    return match.group(1), match.group(2).removesuffix(".json")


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


def _authorized_traces(repair: _DecisionRepair):
    """The staged traces and the identities among them this repair may write, or a refusal."""
    store, run_id, redactor, row = repair.store, repair.run_id, repair.redactor, repair.manifest[0]
    candidate = _inside_regular_file(repair.stage, row.staged_path)
    destination = _destination(store.runs_dir, run_id, store.reports_dir, row.destination)
    payload, _candidate_text = _json_object(candidate)
    try:
        traces = analysis_models_mod.DecisionTraceSet.from_dict(redactor.payload(payload))
    except (TypeError, ValueError) as error:
        raise RepairPublicationError(f"decision trace candidate is invalid: {error}") from error
    normalized = traces.to_dict()
    current = analysis_models_mod.DecisionTraceSet.from_dict(kernel_mod.json_file_or_default(destination, {}))
    current_payload = current.to_dict()
    required = tuple(row for row in getattr(repair.job, "repair_decision_keys", ()) if row.key and row.item)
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
    return traces, required


def _publish_decisions(repair: _DecisionRepair, traces, required) -> RepairCommit:
    store, run_id, redactor, row = repair.store, repair.run_id, repair.redactor, repair.manifest[0]
    destination = _destination(store.runs_dir, run_id, store.reports_dir, row.destination)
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
        return _record_commit(store, run_id, repair.job, [
            CommittedPublication(
                destination=row.destination,
                before_sha256=before_hash,
                after_sha256=_sha256(destination),
                diff=_bounded_diff(before_text, kernel_mod.read_text(destination), redactor),
                reason=row.reason,
            )
        ])


def _inside_regular_file(root: str, relative: str) -> str:
    try:
        candidate = authored_files.regular_file_inside(root, os.path.join(root, *relative.split("/")))
        size = os.path.getsize(candidate)
    except (OSError, ValueError) as error:
        raise RepairPublicationError(f"staged candidate refused: {error}") from error
    if size > _MAX_CANDIDATE_BYTES:
        raise RepairPublicationError("staged candidate must be no larger than 10 MiB")
    return candidate


def _parsed_primary(payload: dict, role: str):
    model = (
        finding_models_mod.InconclusiveFinding if "severity_estimate" in payload else finding_models_mod.CuratedFinding
    )
    try:
        return model.model_validate(payload)
    except (TypeError, ValueError) as error:
        raise RepairPublicationError(f"{role} primary finding is invalid: {error}") from error


def _primary_finding(payload: dict, role: str = "candidate"):
    """The finding `payload` holds, refused when the delivery could not carry its content."""
    finding = _parsed_primary(payload, role)
    errors = aist_validation_mod.authoring_errors(finding)
    if errors:
        raise RepairPublicationError(f"{role} primary finding is invalid: {'; '.join(errors)}")
    return finding


def delivery_refusals(reports_dir: str, relative: str, payload: dict) -> tuple[str, ...]:
    """Why the delivery cannot carry this report: what is wrong with its content, or that it was not published."""
    try:
        _primary_finding(payload, "stored")
    except RepairPublicationError as error:
        return (str(error),)
    address = _primary_address(relative)
    if all(os.path.isfile(path) for path in (
            report_tree.finding_sidecar(reports_dir, *address), report_tree.finding_report(reports_dir, *address))):
        return ()
    return ("the report was not published in full, and nothing is wrong with its content",)


def is_curable(runs_dir: str, run_id: str, reports_dir: str, relative: str) -> bool:
    """Whether a repair has anything to correct in this report: it can be read, and the delivery refuses it for
    itself rather than for what its verdict or its run says."""
    try:
        payload, _text = _json_object(authoritative_primary_source_path(runs_dir, run_id, reports_dir, relative))
    except RepairPublicationError:
        return False
    return bool(delivery_refusals(reports_dir, relative, payload))


def _immutable_primary_projection(payload: dict) -> tuple[type, dict]:
    finding = _parsed_primary(payload, "authoritative")
    projection = finding.model_dump(
        by_alias=True,
        exclude=REPAIRABLE_PRIMARY_FIELDS,
    )
    return type(finding), projection


def authoritative_primary_source_path(
    runs_dir: str,
    run_id: str,
    reports_dir: str,
    relative: str,
) -> str:
    """Resolve the exact existing sidecar or unique raw report input for a repair packet."""
    program, base = _primary_address(relative)
    destination = report_tree.finding_sidecar(reports_dir, program, base)
    if os.path.isfile(destination):
        return destination

    try:
        staged = artifact_store_mod.staged_findings(runs_dir, run_id)
    except OSError as error:
        raise RepairPublicationError("primary finding source directory is unavailable") from error
    matches = [
        candidate.path
        for candidate in staged
        if candidate.program == program and candidate.base == base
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
    _primary_address(relative)
    return source_item, asset


def _primary_identity(repair: _PrimaryRepair, relative: str, finding, jobs, expected_target: str) -> None:
    source_item, asset = _primary_owner_and_destination(relative, finding, jobs, repair.run_id)
    if not expected_target or str(finding.target or "") != expected_target:
        raise RepairPublicationError("primary finding target does not match the run's resolved target")
    source, _text = _json_object(authoritative_primary_source_path(
        repair.store.runs_dir, repair.run_id, repair.store.reports_dir, relative))
    previous = repair.redactor.payload(source)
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
    job: object
    manifest: tuple[RepairPublication, ...]
    committed: RepairCommit | None


def _job_record(store, run_id, job, reference) -> dict:
    """What the store recorded for `job`, refused when `reference` is not the file the store writes it to."""
    if reference != run_folder.workflow_result_ref(store.runs_dir, run_id, job.job_id):
        raise RepairPublicationError(f"repair job {job.job_id!r} does not name its own recorded result")
    try:
        record, _text = _json_object(authored_files.regular_file_inside(
            run_folder.run_dir(store.runs_dir, run_id),
            run_folder.workflow_result_file(store.runs_dir, run_id, job.job_id)))
    except ValueError as error:
        raise RepairPublicationError(f"the recorded result of {job.job_id!r} is refused: {error}") from error
    return record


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
    result = _job_record(store, run_id, job, job.result_ref)
    try:
        settled = workflow_models_mod.JobSettlement.model_validate(result)
    except ValidationError as error:
        raise RepairPublicationError(
            f"recorded repair result cannot be read: {refused_fields(error, 'result')}") from error
    if job.status == JobStatus.PUBLICATION_PENDING and settled.repair_commit is not None:
        raise RepairPublicationError("publication-pending repair result contains a forged repair_commit")
    manifest, committed = tuple(settled.repair_publications or ()), settled.repair_commit
    workflow_models_mod.refuse_unauthorized_publications(job, manifest)
    return RepairCommitState(job, manifest, committed)


def _completed_repair_commit(store, run_id, job_id, state):
    if state.job.status != JobStatus.COMPLETED:
        return None
    committed = state.committed
    if committed and {row.destination for row in committed.publications} == {row.destination for row in state.manifest}:
        _announce_commit(store, run_id, state.job, committed)
        return committed
    raise RepairPublicationError("completed repair result has no committed publication record")


def _prepare_primary_publications(repair: _PrimaryRepair) -> tuple[PreparedRepairPublication, ...]:
    store, run_id, redactor = repair.store, repair.run_id, repair.redactor
    jobs = store.ledger(run_id).jobs
    expected_target = resolved_target_models_mod.ResolvedTarget.model_validate(
        kernel_mod.jload(run_folder.resolved_target_file(store.runs_dir, run_id), {})).target_name
    prepared = []
    for row in repair.manifest:
        candidate = _inside_regular_file(repair.stage, row.staged_path)
        destination = _destination(store.runs_dir, run_id, store.reports_dir, row.destination)
        parent = os.path.dirname(destination)
        allowed_root = os.path.realpath(store.reports_dir)
        if os.path.commonpath((allowed_root, os.path.realpath(parent))) != allowed_root:
            raise RepairPublicationError("repair destination escaped through a symlink")
        payload, _candidate_text = _json_object(candidate)
        finding = _primary_finding(redactor.payload(payload))
        _primary_identity(repair, row.destination, finding, jobs, expected_target)
        # Identity is checked on the candidate as its author staged it; the bytes are measured after the
        # owner's own binding, because that owner binds again on the way to disk. Measuring the staged
        # candidate instead makes this ledger's hash and diff describe a file nobody wrote.
        try:
            finding = artifact_store_mod.bind_finding_identity(store.runs_dir, run_id, finding)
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


def _publish_primary_publications(repair: _PrimaryRepair, prepared, publish_primary) -> RepairCommit:
    store, run_id, redactor = repair.store, repair.run_id, repair.redactor
    publications = []
    with lifecycle_mod.transaction(store.runs_dir, run_id):
        for candidate in prepared:
            row = candidate.publication
            current_hash = _destination_hash(candidate.destination)
            if current_hash not in {row.before_sha256, candidate.after_sha256}:
                raise RepairPublicationError(f"destination {row.destination!r} changed before atomic publication")
            if not callable(publish_primary):
                raise RepairPublicationError("primary finding repair requires its host-side publication owner")
            os.makedirs(os.path.dirname(candidate.destination), exist_ok=True)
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
        return _record_commit(store, run_id, repair.job, publications)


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

    repair = _repair_of(store, run_id, state.job, state.manifest, redactor)
    committed = repair.publish(publish_primary)
    _announce_commit(store, run_id, state.job, committed)
    shutil.rmtree(repair.stage, ignore_errors=True)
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
    result = _job_record(store, run_id, job, job.error_ref)
    try:
        issue = workflow_models_mod.JobFailure.model_validate(result).repair_terminal_issue
    except ValidationError as error:
        raise RepairPublicationError(
            f"repair failure record is not a job failure: {refused_fields(error, 'record')}") from error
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
