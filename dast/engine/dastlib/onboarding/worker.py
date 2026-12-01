"""Drive durable research turns and prepare proposals without giving the model storage authority."""

import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import ValidationError

from dastlib import atlassian
from dastlib.domain.onboarding_models import (
    OnboardingProposal,
    ProposalCheck,
    ProposalDescription,
    ProposedBinding,
    ProposedTarget,
)
from dastlib.gateway.integrators import check_onboarding_access, check_publication_access, target_allowed
from dastlib.onboarding.access import task_storage_key
from dastlib.onboarding.aws_research import investigate_aws
from dastlib.onboarding.lease import maintained_authority
from dastlib.onboarding.preparation import OnboardingPreparation
from dastlib.onboarding.research_models import ResearchDecision, ResearchResult
from dastlib.onboarding.research_session import ResearchResultInvalid, ResearchSession, ResearchSessionSettings
from dastlib.onboarding.resources import ResourceStore
from dastlib.onboarding.runtime import (
    capability_for_binding,
    publisher_for_runtime,
    validate_binding_publication,
)
from dastlib.onboarding.store import OnboardingConflict
from dastlib.registry.spec_models import SECTION_FIELDS
from dastlib.registry.target_bundles import BundleInvalid, dependency_runbook_targets
from dastlib.registry.target_spec import TargetSpec
from dastlib.scenarios.registry import scenario_type_for
from dastlib.workflow.skill_arguments import check_catalog


@dataclass(frozen=True)
class AcceptedResearch:
    result: ResearchResult
    proposal: OnboardingProposal | None = None


class OnboardingWorker:
    def __init__(self, runtime, *, session=None):
        self.runtime = runtime
        self.publisher = publisher_for_runtime(runtime)
        self.store = self.publisher.store
        self.stopping = threading.Event()
        self.settings = ResearchSessionSettings.model_validate(runtime.settings.org.get("onboarding_worker") or {})
        self.preparation = OnboardingPreparation(runtime, self.store)
        self.session = session or ResearchSession(
            self.settings,
            corpus=Path(runtime.skills_dir),
            redactor=self.store.redactor,
            org=runtime.settings.org,
            skill_catalog=check_catalog(runtime.layout.project_root),
            execution_profiles={
                name: profile.model_dump(mode="json") for name, profile in self.preparation.settings.profiles.items()
            },
        )

    def _guard(self, claim):
        if self.stopping.is_set():
            raise RuntimeError("worker is stopping")
        self.store.current_claim(claim)
        connection = self.runtime.open_connection()
        try:
            check_onboarding_access(connection, integrator_id=int(claim.owner), now=self.runtime.now())
        finally:
            connection.close()
        self.store.heartbeat(claim, lease_seconds=self.settings.lease_seconds)

    def run_once(self):
        ResourceStore(self.store).discard_retired_credentials()
        self.preparation.settle_abandoned()
        claim = self.store.claim(lease_seconds=self.settings.lease_seconds)
        if claim is None:
            return None
        try:
            with maintained_authority(lambda: self._guard(claim), interval=self.settings.lease_seconds / 3) as guard:
                return self._research(claim, guard)
        except Exception as error:  # noqa: BLE001 — one failed task must not terminate the host worker
            if isinstance(error, ValidationError):
                detail = "; ".join(
                    f"{'/'.join(map(str, entry['loc']))}: {entry['type']}"
                    for entry in error.errors(include_input=False, include_context=False)
                )
            else:
                detail = str(error) if isinstance(error, (ValueError, OSError, RuntimeError)) else type(error).__name__
            try:
                if self.stopping.is_set():
                    task = self.store.get(claim.owner, claim.task_id)
                    return self.store.checkpoint(
                        claim, notes=task.research_notes, message="Research paused for worker restart."
                    )
                return self.store.fail(claim, error=f"Research did not finish: {detail}")
            except OnboardingConflict:
                # Cancellation or a replacement worker owns the result; this worker cannot overwrite it.
                return self.store.get(claim.owner, claim.task_id)

    def _research(self, claim, guard):
        task = self.store.current_claim(claim)
        task = self.preparation.import_access(claim, task)
        parent_guard = guard

        def guard():
            parent_guard()
            if self.store.current_claim(claim).access != task.access:
                raise OnboardingConflict("host access changed during research")

        directory = Path(self.runtime.layout.onboarding_host_dir) / task_storage_key(task) / "research"
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        workspace = directory / claim.token
        workspace.mkdir(mode=0o700)
        resources = ResourceStore(self.store).materialize(task, directory / f"{claim.token}-inputs")
        resources += self.preparation.evidence_mounts(task)
        with tempfile.TemporaryDirectory(dir=directory, prefix="sources-") as sources:
            resources += self.preparation.source_mounts(task, Path(sources), guard=guard)
            return self._investigate(claim, task, workspace, resources, guard)

    def _investigate(self, claim, task, workspace, resources, guard):
        guard()
        if task.pending_preparation is not None:
            receipt = self.preparation.execute(claim, task.pending_preparation, resources=resources, guard=guard)
            return self.store.checkpoint(
                claim,
                notes=task.research_notes,
                message=f"Recovered preparation {receipt.key}: {receipt.state}. {receipt.detail}",
            )
        accepted = self.session.investigate(
            task, workspace, guard=guard, resources=resources, accept=lambda result: self._accept(claim, result),
        )
        result = accepted.result
        guard()
        if result.decision == ResearchDecision.AWS:
            observation = investigate_aws(task, result.aws, guard=guard)
            return self.store.checkpoint(
                claim,
                notes=result.notes + "\nAWS observation: " + observation.model_dump_json(exclude_none=True),
                message=result.message + "\n" + observation.limitation,
            )
        if result.decision == ResearchDecision.EXECUTE:
            try:
                receipt = self.preparation.execute(claim, result.operation, resources=resources, guard=guard)
            except ValueError as error:
                return self.store.checkpoint(claim, notes=result.notes, message=f"Preparation is unavailable: {error}")
            return self.store.checkpoint(
                claim,
                notes=result.notes,
                message=f"{result.message}\nPreparation {receipt.key}: {receipt.state}. {receipt.detail}",
            )
        return self._apply(claim, result, proposal=accepted.proposal)

    def _accept(self, claim, result: ResearchResult) -> AcceptedResearch:
        try:
            proposal = self._prepare(claim, result) if result.decision == ResearchDecision.PROPOSE else None
        except OnboardingConflict:
            raise
        except (BundleInvalid, ValueError) as error:
            raise ResearchResultInvalid(self.store.redactor(str(error))) from error
        return AcceptedResearch(result, proposal)

    def _apply(self, claim, result: ResearchResult, *, proposal=None):
        if result.decision == ResearchDecision.CONTINUE:
            return self.store.checkpoint(claim, notes=result.notes, message=result.message)
        if result.decision == ResearchDecision.QUESTION:
            return self.store.finish(claim, notes=result.notes, message=result.message)
        self._guard(claim)
        return self.store.finish(claim, notes=result.notes, message=result.message, proposal=proposal)

    def _prepare(self, claim, result: ResearchResult) -> OnboardingProposal:
        task = self.store.current_claim(claim)
        request = task.request
        targets = []
        descriptions = []
        checks = []
        for draft in result.drafts:
            self._guard(claim)
            self.preparation.validate_account_references(task, draft.target.auth)
            self.preparation.validate_source_references(task, draft.target)
            if request.create_binding != (draft.binding is not None):
                raise BundleInvalid(
                    "The operator requested a project binding; include its repository selection and parameters"
                    if request.create_binding else "The operator requested a target without a project binding"
                )
            if draft.target.tracker is not None and not atlassian.site_url(self.runtime.settings.org):
                raise BundleInvalid(
                    "tracker: this installation has no configured tracker transport; "
                    "omit the optional block and continue independent target research"
                )
            payload = draft.target.model_dump(mode="json", by_alias=True, exclude_unset=True)
            if "sources" in payload or draft.source_archives:
                sources = ResourceStore(self.store).retain_sources(
                    task, getattr(draft.target, "sources", ()), draft.source_archives,
                    project_root=self.runtime.layout.instance_root,
                )
                payload["sources"] = [source.model_dump(mode="json", exclude_unset=True) for source in sources]
            files = {**draft.files, "target.yaml": yaml.safe_dump(payload, sort_keys=False)}
            if self.store.redactor.payload(files) != files:
                raise BundleInvalid("draft contains a credential value; use a credential reference")
            with tempfile.TemporaryDirectory(
                dir=self.runtime.layout.onboarding_host_dir, prefix=".draft-",
            ) as temporary:
                directory = Path(temporary)
                for name, content in files.items():
                    path = directory / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(content, encoding="utf-8")
                manifest = self.publisher.bundles.prepare(directory, dependencies=self._dependencies(claim, payload))
            descriptions.append(
                ProposalDescription(
                    target=manifest.target,
                    description=payload["description"],
                    scenario=scenario_type_for(payload),
                    component_type=payload["component_type"],
                )
            )
            for section, spec_field in SECTION_FIELDS.items():
                for check in payload.get(spec_field) or []:
                    checks.append(
                        ProposalCheck(
                            target=manifest.target,
                            category=section,
                            id=check.get("id", ""),
                            skill=check["skill"],
                            scope=check.get("scope", ""),
                            configuration=check,
                        )
                    )
            connection = self.runtime.open_connection()
            try:
                check_publication_access(
                    connection,
                    integrator_id=int(claim.owner),
                    target=manifest.target,
                    now=self.runtime.now(),
                    replacing=draft.replaces_revision is not None,
                )
            finally:
                connection.close()
            binding = None
            if draft.binding is not None:
                capability = capability_for_binding(TargetSpec.from_mapping(payload))
                binding = ProposedBinding(
                    capability_revision=capability.capability_revision,
                    schema_digest=capability.schema_digest,
                    source_repo_key=draft.binding.source_repo_key,
                    parameter_snapshot=draft.binding.parameters,
                )
            target = ProposedTarget(
                target=manifest.target,
                revision=manifest.revision,
                replaces_revision=draft.replaces_revision,
                binding=binding,
            )
            validate_binding_publication(self.publisher.bundles, target)
            targets.append(target)
        if len({target.target for target in targets}) != len(targets):
            raise BundleInvalid("proposal contains duplicate target names")
        return OnboardingProposal(
            summary=result.message,
            targets=tuple(targets),
            review=result.review,
            limitations=result.limitations,
            descriptions=tuple(descriptions),
            checks=tuple(checks),
        )

    def _dependencies(self, claim, payload):
        """Reuse the integrator's existing target access when freezing shared setup documents."""
        dependencies = {}
        with self.runtime.open_connection() as connection:
            integrator = check_onboarding_access(connection, integrator_id=int(claim.owner), now=self.runtime.now())
            for name in dependency_runbook_targets(payload):
                if not target_allowed(integrator, name):
                    raise BundleInvalid(f"dependency setup target {name!r} is not granted to this integrator")
                spec = self.runtime.load_spec(name)
                if spec is None:
                    raise BundleInvalid(f"dependency setup target {name!r} is unavailable")
                dependencies[name] = Path(spec.directory)
        return dependencies
