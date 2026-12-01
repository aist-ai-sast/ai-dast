"""Typed readers and context assembly shared by agent-input projectors."""

from __future__ import annotations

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
from dastlib.domain.workflow_models import (
    SESSION_OPEN_JOB_STATUSES,
    JobLedger,
    JobPurpose,
    may_have_external_side_effects,
)
from dastlib.run.activity_writer import ActivityEvidence
from dastlib.source_archives import archive_path, materialize_source_archive
from dastlib.workflow import job_refusals as job_refusals_mod, skill_arguments
from dastlib.workflow.agent_input_models import (
    AgentInputBuildError,
    ArtifactReadState,
    AuthProjection,
    CheckOverlap,
    PacketVerdict,
    PreparedResources,
    RecoveryActivity,
    RecoveryContext,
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
        instance_root="",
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
        self.hashes: dict[str, str] = {}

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
        relative = os.path.relpath(checked, run_folder.run_dir(self.runs_dir, self.run_id))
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
        reference = (
            os.path.relpath(checked, self.project_root)
            if os.path.commonpath((checked, self.project_root)) == self.project_root else checked
        )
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


def _evidence_for(projection, verdict):
    """The activity rows and captured content a recorded verdict cites."""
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
                    content = projection.text(content_path, required=True)
                rows.append({"activity": row, "content": content})
    except OSError as error:
        if wanted:
            raise AgentInputBuildError(f"cited activity is unreadable: {error}") from error
    if wanted != {int(row["activity"]["seq"]) for row in rows}:
        raise AgentInputBuildError("one or more exact cited activity sequences are absent")
    return rows


def _recovery_context(projection, job):
    """Every refusal this requeued job has been given, plus the prior attempt's attributable evidence."""
    previous_attempt = int(job.attempt or 0) - 1
    if previous_attempt < 1 or not str(job.error_ref or ""):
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
            if (producer.job_id, producer.attempt) != (job.job_id, previous_attempt):
                continue
            activity.append(
                RecoveryActivity(
                    seq=int(row.get("seq") or 0),
                    command=str(row.get("command") or ""),
                    description=str(row.get("description") or ""),
                    exit_code=row.get("exit_code"),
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
        {"verdict_id": check_result_models.PublishedCheckResult.model_validate(row).identity,
         **{key: row.get(key, "") for key in ("target", "item", "status", "check_id")}}
        for row in (rows if isinstance(rows, list) else ())
        if isinstance(row, dict)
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
        {"job_id": job.job_id, "status": job.status, "skill": job.skill,
         "scope": list(job.scope), "objective": str(job.objective)[:200]}
        for job in parsed.jobs
        if job.purpose == JobPurpose.CHECK and job.status in SESSION_OPEN_JOB_STATUSES
    )


def check_overlap(verdicts, ledger, targets, job_id, *, limit=64):
    """The bounded recorded/open hint for one check's assets."""
    hosts = {_asset_host(target) for target in targets}
    recorded = [row for row in _settled_ledger(verdicts) if _asset_host(row["target"]) in hosts]
    pending = [row for row in _in_flight_checks(ledger) if row["job_id"] != job_id
               and any(_asset_host(asset) in hosts for asset in row["scope"])]
    return CheckOverlap(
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
        default=runbook_artifact_models.RunbookArtifact().model_dump(by_alias=True, exclude_unset=True),
    )


def _prepared_launch(launch):
    launch = launch if isinstance(launch, dict) else {}
    prepared = launch.get("prepared") if isinstance(launch.get("prepared"), dict) else {}
    return launch, prepared


def _auth_projection(launch):
    _launch, prepared = _prepared_launch(launch)
    auth = prepared.get("auth") if isinstance(prepared.get("auth"), dict) else {}
    return AuthProjection(
        methods=tuple(auth.get("methods") or []),
        credentials_store=str(auth.get("credentials_store") or ""),
        missing_account_refs=tuple(str(value) for value in auth.get("missing_account_refs") or []),
    )


def _resolved_auth_methods(p) -> tuple:
    """Snapshot authentication descriptors, using the same derivation as `dast job auth_methods`."""
    snapshot = p.json(run_folder.resolved_target_file(p.runs_dir, p.run_id))
    try:
        return skill_arguments.resolved_auth_methods(snapshot)
    except ValueError as error:
        raise AgentInputBuildError(f"cannot resolve auth_methods: {error}") from error


def _resolved_account_privileges(p) -> dict:
    """Store key -> the privilege its spec row declares, for this run's resolved identities.

    Keys, never values: an account key is not a secret, and a check that receives one asks the shared
    credential mechanism for the value — which keeps the secret out of the invocation line and out of
    the activity log.

    Read from the snapshot rather than re-derived here: Phase 0 already decided which stand and tier
    this run is on, and deciding it twice is how the two answers drift apart.
    """
    snapshot = p.json(run_folder.resolved_target_file(p.runs_dir, p.run_id))
    rows = snapshot.get("account_privileges") if isinstance(snapshot, dict) else None
    if not isinstance(rows, dict):
        return {}
    return {str(key): str(value) for key, value in rows.items() if str(key) and str(value)}


def _fixtures_by_key(payload) -> dict:
    """What the setup runbook prepared, keyed by its `record_key`.

    A file path reaches a check only through here, because no run value carries one. The runbook agent
    owes every fixture a stable explicit key, so the argument map addresses one by that key rather than
    the check searching the packet for a row that looks right.
    """
    artifact = runbook_artifact_models.RunbookArtifact.model_validate(payload if isinstance(payload, dict) else {})
    return {row.record_key: row.payload for row in artifact.fixture_ids if row.record_key}


def _prepared_resources(
    payload,
    *,
    account_refs=(),
    dependency_refs=(),
    include_accounts=True,
    include_fixtures=True,
    include_dependencies=True,
    include_resources=False,
):
    """Select existing runbook rows without inventing another runbook representation."""
    artifact = runbook_artifact_models.RunbookArtifact.model_validate(payload if isinstance(payload, dict) else {})
    wanted_accounts = {str(value) for value in account_refs if str(value)}
    wanted_dependencies = {str(value) for value in dependency_refs if str(value)}
    return PreparedResources(
        accounts=tuple(
            row
            for row in artifact.accounts_created
            if include_accounts and (not wanted_accounts or row.record_key in wanted_accounts)
        ),
        fixtures=tuple(artifact.fixture_ids) if include_fixtures else (),
        dependencies=tuple(
            row
            for row in artifact.dependency_ids
            if include_dependencies and (not wanted_dependencies or row.record_key in wanted_dependencies)
        ),
        resources=tuple(artifact.created_resources) if include_resources else (),
    )


def _prepared_runbooks(p, *, references=(), generic=()):
    """Return exact reviewed runbook references; bulky procedures stay readable on demand."""
    target_name = str(p.target_spec.name or "")
    shared_root = os.path.realpath(
        p.target_spec.bundle.shared_runbooks_directory if p.target_spec.bundle
        else os.path.join(p.project_root, "dast", "runbooks")
    )
    current_target = os.path.realpath(
        p.target_spec.directory or os.path.join(p.project_root, "dast", "targets", target_name)
    )
    manifest = p.target_spec.bundle.verify() if p.target_spec.bundle is not None else None
    target_root = current_target if p.target_spec.bundle else os.path.dirname(current_target)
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
