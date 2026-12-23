"""Drive durable host research turns and hand their proposals to admission."""

import logging
import shutil
import threading
from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from dastlib.domain.onboarding_models import OnboardingProposal, OnboardingState
from dastlib.gateway.integrators import check_onboarding_access
from dastlib.onboarding.admission import ProposalAdmission
from dastlib.onboarding.aws_research import investigate_aws
from dastlib.onboarding.lease import maintained_authority
from dastlib.onboarding.preparation import OnboardingPreparation
from dastlib.onboarding.research_models import ResearchDecision, ResearchResult
from dastlib.onboarding.research_session import ResearchSession, ResearchSessionSettings, ResearchTurn
from dastlib.onboarding.resources import ResourceStore
from dastlib.onboarding.runtime import publisher_for_runtime
from dastlib.onboarding.store import OnboardingConflict, task_directory, task_storage_key, turn_workspace
from dastlib.run import runner_host
from dastlib.workflow.skill_arguments import check_catalog

logger = logging.getLogger(__name__)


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
        self.admission = ProposalAdmission(runtime, self.publisher)
        self.session = session or ResearchSession(
            self.settings,
            corpus=Path(runtime.skills_dir),
            project_root=runtime.layout.project_root,
            history_dir=runtime.layout.history_dir,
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
        self.preparation.settle_abandoned(exclusive=self.publisher.exclusive)
        self._delete_pending()
        claim = self.store.claim(lease_seconds=self.settings.lease_seconds)
        if claim is None:
            return None
        try:
            with self.publisher.exclusive(claim.task_id) as held:
                if not held:
                    return self.store.get(claim.owner, claim.task_id)
                with maintained_authority(
                    lambda: self._guard(claim), interval=self.settings.lease_seconds / 3,
                ) as guard:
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

    def _delete_pending(self):
        for task in self.store.pending_tasks(OnboardingState.DELETING):
            with self.publisher.exclusive(task.id) as held:
                if not held:
                    continue
                try:
                    namespace = task_directory(self.runtime.layout, task)
                    prompt = str(Path(self.runtime.skills_dir) / "onboarding-research.md")
                    sessions = runner_host.live_sessions_for_run(
                        str(namespace), f"onboarding-{task.id}", prompt_file=prompt,
                    )
                    runner_host.stop_sessions(
                        sessions, grace_seconds=self.settings.stop_grace_seconds,
                        poll_seconds=self.settings.poll_seconds, prompt_file=prompt,
                    )
                    self.store.delete(task, cleanup=self._remove_task_files)
                except (OSError, ValueError, RuntimeError) as error:
                    logger.warning("Onboarding deletion %s will retry: %s", task.id, self.store.redactor(str(error)))

    def _remove_task_files(self, task, resource_ids):
        self.preparation.executor.discard(task_storage_key(task), task.preparation)
        ResourceStore(self.store).discard_task(task, resource_ids)
        for directory in (
            task_directory(self.runtime.layout, task),
            Path(runner_host.session_scratch_root(f"onboarding-{task.id}")),
        ):
            if directory.exists():
                shutil.rmtree(directory)

    def _research(self, claim, guard):
        task = self.store.current_claim(claim)
        task = self.preparation.import_credentials(claim, task)
        workspace = turn_workspace(self.runtime.layout, task, claim)
        workspace.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        workspace.mkdir(mode=0o700)
        resources = ResourceStore(self.store).materialize(task, workspace.with_name(f"{claim.token}-inputs"))
        resources += self.preparation.evidence_mounts(task)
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
        accepted = self.session.investigate(ResearchTurn(
            claim, task, workspace, self.admission.drafts_directory(task), guard, resources,
            accept=lambda result, redact: AcceptedResearch(result, self.admission.admit(claim, result, redact=redact)),
            progress=lambda text: self._progress(claim, text),
        ))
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

    def _progress(self, claim, text):
        try:
            self.store.record_progress(claim, text)
        except OnboardingConflict:
            # Drain the process output after cancellation; the authority watcher owns its stop.
            return

    def _apply(self, claim, result: ResearchResult, *, proposal=None):
        if result.decision == ResearchDecision.CONTINUE:
            return self.store.checkpoint(claim, notes=result.notes, message=result.message)
        if result.decision == ResearchDecision.QUESTION:
            return self.store.finish(claim, notes=result.notes, message=result.message)
        self._guard(claim)
        return self.store.finish(claim, notes=result.notes, message=result.message, proposal=proposal)
