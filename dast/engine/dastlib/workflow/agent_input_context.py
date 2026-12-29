"""Typed readers and context assembly shared by agent-input projectors."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import ValidationError

from dastlib import (
    kernel as kernel_mod,
    layout as layout_mod,
    run_folder,
)
from dastlib.domain import (
    check_result_models,
    plan_models,
    runbook_artifact_models,
)
from dastlib.domain.check_result_models import VerdictStatus
from dastlib.domain.launch_models import RunPreparation, WorkflowLaunch
from dastlib.domain.workflow_models import (
    SESSION_OPEN_JOB_STATUSES,
    JobLedger,
    JobPurpose,
    may_have_external_side_effects,
)
from dastlib.layout import document_reference
from dastlib.registry.target_bundles import reviewed_document_roots
from dastlib.run.activity_writer import ActivityEvidence
from dastlib.source_archives import archive_path, materialize_source_archive
from dastlib.workflow import job_refusals as job_refusals_mod, skill_arguments
from dastlib.workflow.agent_input_models import (
    AgentInputBuildError,
    ArtifactReadState,
    AuthProjection,
    CheckOverlap,
    InFlightCheck,
    PacketVerdict,
    PreparedResources,
    RecoveryActivity,
    RecoveryContext,
    SettledVerdict,
    UnreadSection,
)


def unread(state: ArtifactReadState, detail="") -> dict:
    """A section a read could not fill, in the packet's own form: the context field it fills is JSON."""
    return UnreadSection(status=state, detail=detail).model_dump(mode="json")


def is_unread(section) -> bool:
    """Whether a prepared section is a read that projected no artifact."""
    try:
        UnreadSection.model_validate(section)
    except ValidationError:
        return False
    return True


def _normal_boundary(paths) -> tuple[str, ...]:
    return tuple(sorted({os.path.realpath(os.fspath(path)) for path in paths if os.fspath(path)}))


def _assert_readable(path: str, boundary: tuple[str, ...]) -> str:
    candidate = os.path.realpath(path)
    for denied in boundary:
        try:
            inside = os.path.commonpath((candidate, denied)) == denied
        except ValueError:
            inside = False
        if inside:
            raise AgentInputBuildError(f"agent input refused a read inside session boundary: {path}")
    return candidate


def _readable_source_checkouts(projection, *, job_id: str) -> dict[str, str]:
    """This target's clones, with every one the session may not read reduced to "".

    A scenario states its own read boundary, and for the black-box and network scenarios that boundary IS
    the sources root. Binding `source_root` from the map alone would hand such a job a path its own
    session cannot open: the check greps nothing, and an empty result is the same shape as a clean tree —
    so it reports `safe` about code it never read. Refusing the job instead is the whole point of the
    argument map, and this is the one place that knows the boundary.
    """
    readable: dict[str, str] = {}
    if projection.target_spec is None:
        return readable
    for repo, path in layout_mod.target_source_checkouts(
        projection.instance_root,
        projection.target_spec.repos,
        projection.target_spec.source_repository_names(),
    ).items():
        try:
            readable[repo] = _assert_readable(path, projection.boundary) if path else ""
        except AgentInputBuildError:
            readable[repo] = ""
    for name, archive in projection.target_spec.source_archives().items():
        try:
            _assert_readable(str(archive_path(projection.instance_root, archive)), projection.boundary)
        except AgentInputBuildError:
            readable[name] = ""
            continue
        work = Path(run_folder.check_work_dir(projection.runs_dir, projection.run_id, job_id))
        work.mkdir(parents=True, exist_ok=True)
        destination = Path(tempfile.mkdtemp(dir=work, prefix="source-"))
        try:
            materialize_source_archive(projection.instance_root, archive, destination)
        except (OSError, ValueError) as error:
            raise AgentInputBuildError(f"cannot prepare source archive {name!r}: {error}") from error
        readable[name] = str(destination)
    return readable


class _Projection:
    def __init__(
        self, *, runs_dir, run_id, project_root, reports_dir, boundary, target_spec, callback=None, work_dir="",
        draft_file="", instance_root="",
    ):
        self.runs_dir = runs_dir
        self.run_id = run_id
        self.project_root = project_root
        self.instance_root = instance_root or project_root
        self.reports_dir = reports_dir
        self.boundary = _normal_boundary(boundary)
        self.target_spec = target_spec
        # Already registered by the caller when the contract declares it, so a projector reads the
        # channel's facts the same way it reads every other prepared input.
        self.callback = dict(callback or {})
        # Already created by the same caller, for the same reason.
        self.work_dir = str(work_dir or "")
        self.draft_file = str(draft_file or "")
        self.hashes: dict[str, str] = {}
        self._hashed_from = run_folder.run_dir(runs_dir, run_id)

    def of_run(self, run_id):
        """The same reader over an earlier run, recording what it reads beside this run's own inputs."""
        earlier = copy.copy(self)
        earlier.run_id = run_id
        return earlier

    def json(self, path, *, required=False, default=None):
        checked = _assert_readable(path, self.boundary)
        try:
            with open(checked, "rb") as handle:
                raw = handle.read()
            payload = json.loads(raw)
        except FileNotFoundError:
            if required:
                raise AgentInputBuildError(f"required prepared artifact is absent: {path}") from None
            return unread(ArtifactReadState.ABSENT) if default is None else default
        except (OSError, ValueError) as error:
            if required:
                raise AgentInputBuildError(f"required prepared artifact is invalid: {path}: {error}") from error
            return unread(ArtifactReadState.DEGRADED, str(error))
        relative = os.path.relpath(checked, self._hashed_from)
        self.hashes[relative] = "sha256:" + hashlib.sha256(raw).hexdigest()
        return payload

    def text(self, path, *, required=False):
        checked = _assert_readable(path, self.boundary)
        try:
            with open(checked, encoding="utf-8") as handle:
                value = handle.read()
        except OSError as error:
            if required:
                raise AgentInputBuildError(f"required prepared text is unreadable: {path}: {error}") from error
            return ""
        relative = os.path.relpath(checked, self.project_root)
        self.hashes[relative] = "sha256:" + hashlib.sha256(value.encode()).hexdigest()
        return value

    def reference(self, path, *, required=False):
        """Reference engine documents relatively and instance documents by their exact absolute path."""
        checked = _assert_readable(path, self.boundary)
        try:
            with open(checked, "rb") as handle:
                raw = handle.read()
        except OSError as error:
            if required:
                raise AgentInputBuildError(f"required prepared reference is unreadable: {path}: {error}") from error
            return ""
        reference = document_reference(self.project_root, checked)
        self.hashes[reference] = "sha256:" + hashlib.sha256(raw).hexdigest()
        return reference


def select_plan_rows(plan_payload, job):
    """The plan rows a job is assigned, exactly the ids it names."""
    plan = plan_models.CheckPlan.model_validate(plan_payload if isinstance(plan_payload, dict) else {})
    wanted = tuple(job.plan_rows)
    matches = [row for row in plan.all_rows() if row.id in wanted]
    if wanted and {row.id for row in matches} != set(wanted):
        raise AgentInputBuildError(f"plan rows do not contain exact assignment ids {list(wanted)!r}")
    return matches


def _job_repository(rows):
    """The one source repository this job's plan rows name, or "" when none of them names one.

    A job binds one source checkout, so rows naming two repositories are refused here rather than
    resolved by order — the same reason the job is refused for naming two assets.
    """
    named = tuple(dict.fromkeys(row.repository for row in rows if row.repository))
    if len(named) > 1:
        raise AgentInputBuildError(f"a check job reads one repository; got {list(named)!r}")
    return named[0] if named else ""


def check_job_targets(plan_payload, job):
    """Return the concrete assets a check packet binds, using the packet's assignment rule."""
    rows = select_plan_rows(plan_payload, job) if job.plan_rows else []
    return job.check_targets(rows)


def _select_result(rows, job):
    exact_item = str(job.queue_item or (job.inputs[0] if len(job.inputs) == 1 else ""))
    exact_target = str(job.scope[0] if len(job.scope) == 1 else "")
    results = check_result_models.RecordedCheckResults.from_list(rows)
    identity = results.identity_of(check_result_models.ResultAddress(
        verdict_id=job.source_verdict_id, item=exact_item, target=exact_target,
    ))
    selected = results.select(verdict_id=identity) if identity else None
    if selected is None:
        raise AgentInputBuildError(
            f"candidate selection needs one exact ({exact_target!r}, {exact_item!r}) result, got none"
        )
    return selected


def _evidence_for(projection, verdict, *, required=True):
    """The activity rows and captured content a recorded verdict cites.

    `required` is the evidence the packet's work stands on, which refuses the packet when any of it is absent.
    Without it a verdict quoted beside that work brings the rows that resolve.
    """
    wanted = set(check_result_models.cited_evidence_seqs(verdict.evidence_seqs))
    activity_path = run_folder.activity_log_file(projection.runs_dir, projection.run_id)
    _assert_readable(activity_path, projection.boundary)
    rows = []
    try:
        for row, _line in kernel_mod.jsonl_rows(activity_path):
            if row is not None and row.get("seq") in wanted:
                evidence_ref = str(row.get("evidence_file") or "")
                content = ""
                if evidence_ref:
                    content_path = os.path.join(
                        run_folder.run_dir(projection.runs_dir, projection.run_id), evidence_ref
                    )
                    content = projection.text(content_path, required=required)
                rows.append({"activity": row, "content": content})
    except OSError as error:
        if wanted and required:
            raise AgentInputBuildError(f"cited activity is unreadable: {error}") from error
    if required and wanted != {int(row["activity"]["seq"]) for row in rows}:
        raise AgentInputBuildError("one or more exact cited activity sequences are absent")
    return rows


def _recovery_context(projection, job):
    """Every refusal this requeued job has been given, plus what its earlier attempts did.

    None after an attempt that ended by handing the host a command: `error_ref` is then an older refusal's.
    """
    previous_attempt = int(job.attempt or 0) - 1
    if previous_attempt < 1 or not str(job.error_ref or ""):
        return None
    if previous_attempt in job.delegated_attempts:
        return None
    error_path = os.path.join(run_folder.run_dir(projection.runs_dir, projection.run_id), str(job.error_ref))
    refusal = projection.json(error_path, required=True)
    refusals = _prior_refusals(projection, job)
    activity_path = run_folder.activity_log_file(projection.runs_dir, projection.run_id)
    _assert_readable(activity_path, projection.boundary)
    activity = []
    try:
        for row, _line in kernel_mod.jsonl_rows(activity_path):
            if row is None:
                continue
            producer = ActivityEvidence.of(row)
            if producer.job_id != job.job_id or producer.attempt not in range(1, job.attempt):
                continue
            activity.append(
                RecoveryActivity(
                    seq=int(row.get("seq") or 0),
                    command=str(row.get("command") or ""),
                    description=str(row.get("description") or ""),
                    exit_code=row.get("exit_code"),
                    failed=bool(row.get("failed")),
                    evidence_file=str(row.get("evidence_file") or ""),
                )
            )
    except FileNotFoundError:
        pass
    except OSError as error:
        raise AgentInputBuildError(f"prior attempt activity is unreadable: {error}") from error
    return RecoveryContext(
        previous_attempt=previous_attempt,
        refusal=refusal,
        reconcile_external_state=may_have_external_side_effects(
            job.agent_contract, job.env_rules, job.required_outputs
        ),
        activity=tuple(activity),
        refusals=refusals,
    )


def _prior_refusals(projection, job):
    """Each refusal this job collected, read through the boundary by the log's one reader."""
    path = run_folder.workflow_refusals_file(projection.runs_dir, projection.run_id, job.job_id)
    _assert_readable(path, projection.boundary)
    try:
        return job_refusals_mod.read(projection.runs_dir, projection.run_id, job.job_id)
    except job_refusals_mod.RefusalLogUnreadable as error:
        raise AgentInputBuildError(f"prior attempt refusals are unreadable: {error}") from error


def _settled_ledger(rows):
    """What this run has already decided, as the address of each verdict and nothing else.

    Discovery asks one question of the run's verdicts — what is settled, so it can go beyond it. The
    answer is the asset, the item, the status and the provenance; the reasoning behind each verdict is
    the bulk of that artifact and answers a question discovery did not ask.
    """
    return tuple(
        SettledVerdict(
            verdict_id=row.identity, target=row.target, item=row.item, status=row.status, check_id=row.check_id)
        for row in check_result_models.RecordedCheckResults.from_list(rows).rows
    )


def _asset_host(value):
    """The host of a target/asset URL, for comparing a verdict's asset to a job's. Falls back to the
    first path segment when the value carries no scheme, so a bare host compares too."""
    parsed = urlsplit(str(value or ""))
    return (parsed.netloc or parsed.path).split("/")[0]


def _in_flight_checks(ledger):
    """The check jobs already open this run — skill, scope and a bounded objective — so discovery does not
    propose a lead already being worked. Read through the typed `JobLedger` and the `workflow_models`
    open-status set that owns the vocabulary, so a new open status cannot silently drop jobs here."""
    parsed = JobLedger.model_validate(ledger if isinstance(ledger, dict) else {})
    return tuple(
        InFlightCheck(
            job_id=job.job_id, status=job.status, skill=job.skill, scope=tuple(job.scope),
            objective=job.objective[:200])
        for job in parsed.jobs
        if job.purpose == JobPurpose.CHECK and job.status in SESSION_OPEN_JOB_STATUSES
    )


def check_overlap(verdicts, ledger, targets, job_id, *, limit=64):
    """The bounded recorded/open hint for one check: the verdicts the queue review named for it, then its assets'."""
    question = JobLedger.model_validate(ledger if isinstance(ledger, dict) else {}).question_behind(job_id)
    named = question.review.refs if question is not None and question.review is not None else ()
    hosts = {_asset_host(target) for target in targets}
    settled = _settled_ledger(verdicts)
    related = tuple(row for row in settled if row.verdict_id in named)
    recorded = [row for row in settled if row not in related and _asset_host(row.target) in hosts]
    pending = [row for row in _in_flight_checks(ledger) if row.job_id != job_id
               and any(_asset_host(asset) in hosts for asset in row.scope)]
    return CheckOverlap(
        related=related,
        recorded=tuple(recorded[-limit:]),
        recorded_total=len(recorded),
        in_flight=tuple(pending[:limit]),
        in_flight_total=len(pending),
    )


def _findings_only(rows):
    """The verdicts a closing judgement is made from: what was found, not what was cleared.

    Skill growth is proposed from confirmed techniques and the leads left open, so a `safe` or
    `not-tested` row contributes nothing to it and costs its whole reasoning text to carry.
    """
    return tuple(
        PacketVerdict.of(row)
        for row in check_result_models.RecordedCheckResults.from_list(rows).rows
        if row.status in (VerdictStatus.VULN, VerdictStatus.INCONCLUSIVE)
    )


def _tracker_projection(payload, *, terms=()):
    """Return only tracker issues whose owned identities equal this job's item, key or asset."""
    if not isinstance(payload, dict):
        return unread(ArtifactReadState.ABSENT) | {"issues": []}
    wanted = {str(term).strip().casefold() for term in terms if str(term).strip()}
    selected = []
    for issue in payload.get("issues") or ():
        if not isinstance(issue, dict):
            continue
        identities = {
            str(value).strip().casefold()
            for value in (
                issue.get("key"),
                issue.get("summary"),
                *(issue.get("matched_assets") or ()),
            )
            if str(value or "").strip()
        }
        if identities & wanted:
            selected.append(issue)
    return {
        "status": str(payload.get("status") or "unknown"),
        "issues": selected,
        "failures": list(payload.get("failures") or ()),
    }


def _exact_artifact_projection(payload, *, terms=(), sections=()):
    """Select rows addressed by exact job identities while retaining the owner's short summary.

    Optional recon/change/discovery artifacts are run-wide. A check needs their conclusion and rows that
    name its item, skill or asset, not every observation another check produced. Exact field equality keeps
    this projection deterministic; it does not ask Python to interpret security prose.
    """
    if not isinstance(payload, dict):
        return unread(ArtifactReadState.ABSENT)
    if is_unread(payload):
        return payload
    wanted = {str(value) for value in terms if str(value)}
    projected = {
        key: payload[key] for key in ("status", "summary") if key in payload and payload[key] not in (None, "", [], {})
    }
    for section, identity_fields in sections:
        rows = payload.get(section)
        if not isinstance(rows, list):
            continue
        selected = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            identities = {str(row.get(field)) for field in identity_fields if row.get(field) not in (None, "")}
            if identities & wanted or (section == "version_fingerprints" and not row.get("asset")):
                selected.append(row)
        if selected:
            projected[section] = selected
    return projected


def _recon_facts(payload, *, terms=()):
    return _exact_artifact_projection(
        payload,
        terms=terms,
        sections=(
            ("observations", ("item",)),
            ("candidate_surfaces", ("item",)),
            ("anomalies", ("item",)),
        ),
    )


def _change_facts(payload, *, terms=()):
    return _exact_artifact_projection(
        payload,
        terms=terms,
        sections=(
            ("security_relevant", ("area",)),
            ("prioritized_checks", ("target", "skill", "scope")),
            ("changed_endpoints", ("path", "skill", "scope")),
        ),
    )


def _discovery_facts(payload, *, terms=()):
    return _exact_artifact_projection(
        payload,
        terms=terms,
        sections=(
            ("version_fingerprints", ("asset", "component")),
            ("cves_checked", ("id", "identifier")),
            ("new_checks", ("item", "check_id", "skill", "scope")),
            ("security_signals", ("id", "identifier", "resource", "package", "component")),
            ("signal_correlations", ("signal_key", "target_surface")),
            ("advisory_correlations", ("advisory_id", "subject")),
        ),
    )


def _tool_growth_projection(projection):
    directory = _assert_readable(
        run_folder.tool_growth_dir(projection.runs_dir, projection.run_id),
        projection.boundary,
    )
    try:
        with os.scandir(directory) as handle:
            entries = sorted(handle, key=lambda row: row.name)
    except FileNotFoundError:
        return ()
    except OSError as error:
        return (unread(ArtifactReadState.DEGRADED, str(error)),)
    rows = []
    for entry in entries:
        if entry.name.endswith(".json") and entry.is_file(follow_symlinks=False) and not entry.is_symlink():
            rows.append(projection.json(entry.path, required=True))
    return tuple(rows)


def _skill_path(project_root, skill):
    """The skill file for one check assignment, resolved by the module that owns the namespace."""
    try:
        return skill_arguments.skill_path(project_root, skill)
    except skill_arguments.SkillArgumentError as error:
        raise AgentInputBuildError(str(error)) from None


def _launch_payload(projection):
    return projection.json(
        run_folder.workflow_launch_file(projection.runs_dir, projection.run_id),
        required=True,
    )


def _runbook_payload(projection):
    return projection.json(
        run_folder.runbook_file(projection.runs_dir, projection.run_id),
        default={},
    )


def _launch_preparation(launch) -> RunPreparation:
    return WorkflowLaunch.model_validate(launch if isinstance(launch, dict) else {}).prepared


def _auth_projection(launch, runbook):
    """How the run signs in. An account a job has since made usable is no longer one it lacks."""
    auth = _launch_preparation(launch).auth
    usable = {
        row.resource for row in runbook.of_kind(runbook_artifact_models.ResourceKind.ACCOUNT)
        if row.usable
    }
    return AuthProjection(
        methods=tuple(auth.methods or []),
        credentials_store=auth.credentials_store,
        missing_account_refs=tuple(ref for ref in auth.missing_account_refs if ref not in usable),
    )


def _resolved_auth_methods(p) -> tuple:
    """Snapshot authentication descriptors, using the same derivation as `dast job auth_methods`."""
    snapshot = p.json(run_folder.resolved_target_file(p.runs_dir, p.run_id))
    try:
        return skill_arguments.resolved_auth_methods(snapshot)
    except ValueError as error:
        raise AgentInputBuildError(f"cannot resolve auth_methods: {error}") from error


def _resolved_accounts(p) -> tuple:
    """This run's declared-privilege identities (`skill_arguments.resolved_accounts`)."""
    return skill_arguments.resolved_accounts(p.json(run_folder.resolved_target_file(p.runs_dir, p.run_id)))


def _runbook(p) -> runbook_artifact_models.RunbookArtifact:
    payload = _runbook_payload(p)
    return runbook_artifact_models.RunbookArtifact.model_validate({} if is_unread(payload) else payload)


def _prepared_for_checks(runbook):
    """What a job that tests the prepared stand receives: the resources in use, without their cleanup fields."""
    return PreparedResources(
        resources=tuple(row.for_checks() for row in runbook.in_use()),
        values=runbook.values,
        notes=tuple(runbook.notes),
    )


def _prepared_runbooks(p, *, references=(), generic=()):
    """Return exact reviewed runbook references; bulky procedures stay readable on demand."""
    target_name = str(p.target_spec.name or "")
    current_target = os.path.realpath(
        p.target_spec.directory or os.path.join(p.project_root, "dast", "targets", target_name)
    )
    manifest = p.target_spec.bundle.verify() if p.target_spec.bundle is not None else None
    target_root, shared_root = reviewed_document_roots(
        p.target_spec.bundle, project_root=p.project_root, targets_dir=os.path.dirname(current_target))
    paths = {os.path.realpath(os.path.join(shared_root, value)) for value in generic if str(value).strip()}
    for reference in references:
        if str(reference).strip():
            path = (manifest.runbook_path(current_target, str(reference)) if manifest is not None
                    else os.path.join(current_target, str(reference)))
            paths.add(os.path.realpath(path))
    if manifest is not None and any(str(reference).strip() for reference in references):
        # Approved procedures can link supporting documents. The bundle manifest owns that
        # closed document set; interpreting Markdown links remains the researcher's work.
        paths.update(
            os.path.join(current_target, name)
            for name in manifest.files
            if name.endswith(".md")
            and os.path.commonpath((os.path.join(current_target, name), shared_root)) != shared_root
        )
    documents = []
    for path in sorted(paths):
        if not any(os.path.commonpath((path, root)) == root for root in (target_root, shared_root)):
            raise AgentInputBuildError(f"runbook reference escapes repository runbook roots: {path}")
        documents.append(p.reference(path, required=True))
    return tuple(documents)
