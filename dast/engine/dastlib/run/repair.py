"""Filesystem boundary for late-phase repair sessions.

Repair agents may inspect the project and authoritative run facts, but they author candidate derived
artifacts only in their staging directory. Publication remains an engine operation after validation; this
module never treats a write in staging as an accepted run artifact.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import shutil
import stat
from dataclasses import dataclass

from pydantic import ValidationError

from dastlib import finding_sidecar as finding_sidecar_mod, kernel as kernel_mod, report_tree, run_folder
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
from dastlib.run import lifecycle as lifecycle_mod, session_sandbox as session_sandbox_mod

REPAIR_SCOPE = workflow_models_mod.REPAIR_SCOPE
_SAFE_COMPONENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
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

#: The boundary is one mechanism for every confined session; repair keeps the name its callers catch.
RepairSandboxUnavailable = session_sandbox_mod.SandboxUnavailable


RepairPublicationError = workflow_models_mod.RepairResultInvalid


@dataclass(frozen=True)
class RepairSandbox:
    staging_dir: str
    command: tuple[str, ...]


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


def validate_result_manifest(result) -> tuple[RepairPublication, ...]:
    """Validate the agent-to-engine half of repair publication before the job may settle."""
    return workflow_models_mod.validate_repair_publications(result)


def validate_staged_candidates(store, run_id, job, attempt, result) -> tuple[RepairPublication, ...]:
    """Resolve every declared candidate inside the owned staging boundary without publishing it."""
    manifest = validate_result_manifest(result)
    stage = _secure_staging_dir(store.runs_dir, run_id, job.job_id, attempt, create=False)
    for publication in manifest:
        candidate = _inside_regular_file(stage, publication.staged_path)
        _json_object(candidate)
        _destination(store, run_id, publication.destination)
    return manifest


def is_repair_decision(decision) -> bool:
    work_order = decision.get("work_order") if isinstance(decision, dict) else None
    return isinstance(work_order, dict) and work_order.get("repair_scope") == REPAIR_SCOPE


def staging_dir(runs_dir: str, run_id: str, job_id: str, attempt: int) -> str:
    """Return one contained staging directory; identifiers never become traversal components."""
    if not run_id or not _SAFE_COMPONENT.fullmatch(str(job_id or "")) or int(attempt) < 1:
        raise ValueError("repair staging requires a safe job id and positive attempt")
    run_directory = os.path.abspath(run_folder.run_dir(runs_dir, run_id))
    root = os.path.abspath(os.path.join(run_directory, "work", "repair-staging"))
    candidate = os.path.abspath(os.path.join(root, f"{job_id}-{int(attempt)}"))
    if os.path.commonpath((root, candidate)) != root or candidate == root:
        raise ValueError("repair staging escaped its owning run")
    return candidate


def _secure_staging_dir(runs_dir: str, run_id: str, job_id: str, attempt: int, *, create: bool) -> str:
    """Resolve the existing staging path only through runner-owned private directories."""
    stage = staging_dir(runs_dir, run_id, job_id, attempt)
    root = os.path.dirname(stage)
    run_work = os.path.abspath(os.path.join(run_folder.run_dir(runs_dir, run_id), "work"))
    if not os.path.isdir(run_work):
        raise RepairSandboxUnavailable("repair run work directory does not exist")
    for path in (root, stage):
        if create:
            try:
                os.mkdir(path, 0o700)
            except FileExistsError:
                pass
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(path, flags)
        except OSError as error:
            raise RepairSandboxUnavailable(
                f"repair staging component is not a safe directory: {path}: {error}"
            ) from error
        try:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISDIR(metadata.st_mode)
                or metadata.st_uid != os.geteuid()
                or stat.S_IMODE(metadata.st_mode) != 0o700
            ):
                raise RepairSandboxUnavailable("repair staging directories must be runner-owned mode 0700")
        finally:
            os.close(descriptor)
        real = os.path.realpath(path)
        if real != os.path.abspath(path) or os.path.commonpath((run_work, real)) != run_work:
            raise RepairSandboxUnavailable("repair staging path contains a symlink or escapes run work")
    return stage


def submission_paths(runs_dir: str, run_id: str, job_id: str, attempt: int) -> tuple[str, str]:
    """The two mutually exclusive structured outcomes a confined repair session may author."""
    stage = _secure_staging_dir(runs_dir, run_id, job_id, attempt, create=False)
    return os.path.join(stage, "result.json"), os.path.join(stage, "error.json")


def _destination(store, run_id: str, relative: str) -> str:
    if relative == "decisions.json":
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


@dataclass(frozen=True)
class DecisionRepairCandidate:
    publication: RepairPublication
    destination: str
    traces: analysis_models_mod.DecisionTraceSet
    before_sha256: str
    before_text: str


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
    prepared = DecisionRepairCandidate(
        publication=row,
        destination=destination,
        traces=traces,
        before_sha256=before_hash,
        before_text=kernel_mod.read_text(destination) if before_hash != ABSENT_DESTINATION else "",
    )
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
        actual_after = _sha256(destination)
        committed = {
            "version": 1,
            "committed_at": kernel_mod.now_iso(),
            "publications": [
                {
                    "destination": row.destination,
                    "before_sha256": before_hash,
                    "after_sha256": actual_after,
                    "diff": _bounded_diff(prepared.before_text, kernel_mod.read_text(destination), redactor),
                    "reason": row.reason,
                }
            ],
        }
        store._record_repair_commit(run_id, job.job_id, committed)
    store.record_event(
        run_id,
        WorkflowOperation.REPAIR_PUBLISHED,
        f"repair {job.job_id} published decisions.json {before_hash[:12]}->{actual_after[:12]}",
        phase=job.phase,
        once=True,
    )
    shutil.rmtree(stage, ignore_errors=True)
    return committed


def _inside_regular_file(root: str, relative: str) -> str:
    candidate = os.path.join(root, *relative.split("/"))
    real_root = os.path.realpath(root)
    real_candidate = os.path.realpath(candidate)
    try:
        inside = os.path.commonpath((real_root, real_candidate)) == real_root
    except ValueError:
        inside = False
    if not inside or real_candidate == real_root or os.path.islink(candidate):
        raise RepairPublicationError("staged candidate escaped through a path or symlink")
    try:
        size = os.path.getsize(candidate)
    except OSError as error:
        raise RepairPublicationError(f"staged candidate is unavailable: {error}") from error
    if not os.path.isfile(candidate) or size > _MAX_CANDIDATE_BYTES:
        raise RepairPublicationError("staged candidate must be a regular file no larger than 10 MiB")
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
    diff = "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile="before",
            tofile="after",
        )
    )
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
    result: dict
    manifest: tuple[RepairPublication, ...]


def _load_repair_commit_state(store, run_id, job_id, attempt):
    ledger = store.ledger(run_id)
    job = next((row for row in ledger.jobs if row.job_id == job_id), None)
    if (
        job is None
        or job.status not in {JobStatus.PUBLICATION_PENDING, JobStatus.COMPLETED}
        or getattr(job, "repair_scope", "") != REPAIR_SCOPE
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
        manifest = validate_result_manifest(result)
    else:
        if set(result) != {"outcome", "outputs", "repair_publications", "repair_commit"}:
            raise RepairPublicationError("completed repair result has no committed publication record")
        manifest = validate_result_manifest(
            {
                "outcome": result["outcome"],
                "outputs": result["outputs"],
                "repair_publications": result["repair_publications"],
            }
        )
    authorized = {str(value) for value in getattr(job, "repair_destinations", ()) if value}
    if not authorized or {row.destination for row in manifest} != authorized:
        raise RepairPublicationError("repair manifest does not match its engine-authorized destinations")
    return RepairCommitState(ledger, job, result, manifest)


def _completed_repair_commit(store, run_id, job_id, state):
    if state.job.status != JobStatus.COMPLETED:
        return None
    committed = state.result.get("repair_commit")
    if isinstance(committed, dict):
        expected = {row.destination for row in state.manifest}
        recorded = {row.get("destination") for row in committed.get("publications", ()) if isinstance(row, dict)}
        if expected == recorded:
            summary = ", ".join(
                f"{row.get('destination')} {str(row.get('before_sha256') or '')[:12]}"
                f"->{str(row.get('after_sha256') or '')[:12]}"
                for row in committed.get("publications", ())
                if isinstance(row, dict)
            )
            store.record_event(
                run_id,
                WorkflowOperation.REPAIR_PUBLISHED,
                f"repair {job_id} published {summary}",
                phase=state.job.phase,
                once=True,
            )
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
) -> tuple[dict, list[dict]]:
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
                {
                    "destination": row.destination,
                    "before_sha256": candidate.before_sha256,
                    "after_sha256": candidate.after_sha256,
                    "diff": _bounded_diff(candidate.before_text, candidate.after_text, redactor),
                    "reason": row.reason,
                }
            )
        committed = {
            "version": 1,
            "committed_at": kernel_mod.now_iso(),
            "publications": publications,
        }
        store._record_repair_commit(run_id, job.job_id, committed)
    return committed, publications


def commit_completed(
    store,
    run_id: str,
    job_id: str,
    attempt: int,
    *,
    redactor=None,
    publish_primary=None,
) -> dict:
    """Publish one validated repair attempt under the run lifecycle lock."""
    state = _load_repair_commit_state(store, run_id, job_id, attempt)
    if committed := _completed_repair_commit(store, run_id, job_id, state):
        return committed

    stage = _secure_staging_dir(store.runs_dir, run_id, job_id, attempt, create=False)
    if {row.destination for row in state.manifest} == {"decisions.json"}:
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
    committed, publications = _publish_primary_publications(
        store,
        run_id,
        state.job,
        prepared,
        publish_primary,
        redactor,
    )
    summary = ", ".join(
        f"{row['destination']} {row['before_sha256'][:12]}->{row['after_sha256'][:12]}" for row in publications
    )
    store.record_event(
        run_id,
        WorkflowOperation.REPAIR_PUBLISHED,
        f"repair {job_id} published {summary}",
        phase=state.job.phase,
        once=True,
    )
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
        or getattr(job, "repair_scope", "") != REPAIR_SCOPE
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
    shutil.rmtree(staging_dir(store.runs_dir, run_id, job_id, attempt), ignore_errors=True)
    return {"recorded": True, "issue_id": row["issue_id"]}


def prepare(
    command,
    *,
    project_root: str,
    runs_dir: str,
    run_id: str,
    job_id: str,
    attempt: int,
    masked_paths=(),
    writable_paths=(),
    bwrap: str = "",
) -> RepairSandbox:
    """Confine a repair session: a read-only root plus its own staging directory to author in.

    The boundary itself is `session_sandbox`'s; what repair adds is the staging directory and the checks that
    it is the runner's own.
    """
    run_directory = os.path.abspath(run_folder.run_dir(runs_dir, run_id))
    stage = _secure_staging_dir(runs_dir, run_id, job_id, attempt, create=True)
    if not os.path.isdir(run_directory):
        raise RepairSandboxUnavailable("repair run directory does not exist")
    sandbox = session_sandbox_mod.build(
        command,
        project_root=project_root,
        note_dir=run_directory,
        masked_paths=masked_paths,
        read_only_root=True,
        hide_private_home=True,
        die_with_parent=True,
        writable_paths=(stage, *writable_paths),
        env=(("DAST_REPAIR_STAGING", stage), ("DAST_REPAIR_SCOPE", REPAIR_SCOPE)),
        bwrap=bwrap,
    )
    return RepairSandbox(stage, sandbox.command)
