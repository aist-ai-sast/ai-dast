"""Drive durable host research turns and hand their proposals to admission."""

import logging
import threading
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from pydantic import ValidationError

from dastlib.domain.onboarding_models import OnboardingProposal, OnboardingState, StoppedSession
from dastlib.domain.onboarding_resources import ResourceKind
from dastlib.gateway.integrators import check_onboarding_access
from dastlib.onboarding.admission import ProposalAdmission
from dastlib.onboarding.aws_research import investigate_aws
from dastlib.onboarding.lease import maintained_authority
from dastlib.onboarding.operator_inbox import OperatorInbox
from dastlib.onboarding.outline_watch import OutlineWatch
from dastlib.onboarding.preparation import OnboardingPreparation
from dastlib.onboarding.research_models import ResearchDecision, ResearchResult
from dastlib.onboarding.research_session import ResearchSession, ResearchSessionSettings, ResearchTurn
from dastlib.onboarding.resources import ResourceStore
from dastlib.onboarding.runtime import publisher_for_runtime
from dastlib.onboarding.store import (
    OnboardingConflict,
    kept_inputs,
    task_directory,
    task_storage_key,
    turn_inputs,
    turn_workspace,
)
from dastlib.run import runner_host, session_processes, session_sandbox
from dastlib.run.stopped_session import SessionStopped
from dastlib.shared_files import remove_tree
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
            boundary=session_sandbox.SessionBoundary.of(runtime.layout),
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
        self.store.held_task(claim)
        connection = self.runtime.open_connection()
        try:
            check_onboarding_access(connection, integrator_id=int(claim.owner), now=self.runtime.now())
        finally:
            connection.close()
        self.store.heartbeat(claim, lease_seconds=self.settings.lease_seconds)

    def run_once(self):
        ResourceStore(self.store).discard_retired(exclusive=self.publisher.exclusive)
        self.preparation.settle_abandoned(exclusive=self.publisher.exclusive)
        self._discard_left_inputs()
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
                    return self.store.checkpoint(claim, message="Research paused for worker restart.", interrupted=True,
                                                 stopped_session=self.store.held_task(claim).stopped_session)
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
                    sessions = session_processes.live_sessions_for_run(
                        str(namespace), f"onboarding-{task.id}", prompt_file=prompt,
                    )
                    session_processes.stop_sessions(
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
                remove_tree(directory)

    def _research(self, claim, guard):
        task = self.store.held_task(claim)
        task = self.preparation.import_credentials(claim, task)
        workspace = turn_workspace(self.runtime.layout, task, claim)
        workspace.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        workspace.mkdir(mode=0o700)
        inputs = turn_inputs(self.runtime.layout, task, claim)
        try:
            resources = ResourceStore(self.store).materialize(task, inputs)
            for mount in resources:
                if mount.resource.problem:
                    task = self.store.record_resource_problem(claim, mount.resource.id, mount.resource.problem)
            resources += self.preparation.evidence_mounts(task)
            return self._investigate(claim, task, workspace, resources, guard)
        finally:
            self._discard_inputs(claim.owner, claim.task_id)

    def _discard_left_inputs(self):
        """Delete the attachment copies of turns that ended without doing it, whatever became of their task."""
        kept = kept_inputs(self.runtime.layout)
        for task in self.store.identities() if kept else ():
            if task_directory(self.runtime.layout, task) in kept:
                with self.publisher.exclusive(task.id) as held:
                    if held:
                        self._discard_inputs(task.owner, task.id)

    def _discard_inputs(self, owner, task_id):
        """Delete the copies finished turns read; the caller holds the task's exclusive lock.

        A pending preparation outlives its turn and its container still reads them, so they wait until it settles.
        """
        task = self.store.get(owner, task_id)
        if task.pending_preparation is not None:
            return
        for copies in kept_inputs(self.runtime.layout).get(task_directory(self.runtime.layout, task), ()):
            try:
                remove_tree(copies)
            except OSError as error:
                logger.warning("Attachment copies in %s could not be deleted; cleanup will retry: %s", copies, error)

    def _investigate(self, claim, task, workspace, resources, guard):
        guard()
        if task.pending_preparation is not None:
            if task.stopped:
                receipt = self.preparation.stop(claim, task.pending_preparation, guard=guard)
            else:
                receipt = self.preparation.execute(claim, task.pending_preparation, resources=resources, guard=guard)
            return self.store.checkpoint(
                claim,
                message=f"Recovered preparation {receipt.key}: {receipt.state}. {receipt.detail}",
                stopped_session=task.stopped_session,
            )
        if task.stopped:
            return self.store.checkpoint(claim, message="", stopped_session=task.stopped_session)
        self.admission.prepare_notes(task)
        outline = OutlineWatch(self.store, self.admission, claim, task)
        turn = ResearchTurn(
            claim, task, workspace, self.admission.drafts_directory(task), guard, resources,
            accept=lambda result, redact: AcceptedResearch(result, self.admission.admit(claim, result, redact=redact)),
            progress=partial(self._progress, claim, outline),
            inbox=OperatorInbox(self.store, claim),
            credentials=tuple(resource for resource in ResourceStore(self.store).for_task(task)
                              if resource.kind == ResourceKind.CREDENTIALS),
        )
        try:
            accepted = self.session.investigate(turn)
        except SessionStopped as stopped:
            outline.refresh()
            return self.store.checkpoint(claim, message="", stopped_session=(
                task.stopped_session if stopped.took_no_turn else StoppedSession(
                    **stopped.attribution.model_dump(include={"job_id", "attempt"}),
                    input_revision=self.store.held_task(claim).claimed_input_revision,
                )))
        result = accepted.result
        guard()
        outline.refresh()
        if result.decision == ResearchDecision.AWS:
            observation = investigate_aws(task, result.aws, guard=guard)
            self.admission.add_note(task, "AWS observation: " + observation.model_dump_json(exclude_none=True))
            return self.store.checkpoint(claim, message=result.message + "\n" + observation.limitation)
        if result.decision == ResearchDecision.EXECUTE:
            try:
                receipt = self.preparation.execute(claim, result.operation, resources=resources, guard=guard)
            except ValueError as error:
                return self.store.checkpoint(claim, message=f"{result.message}\nPreparation did not start: {error}")
            return self.store.checkpoint(
                claim,
                message=f"{result.message}\nPreparation {receipt.key}: {receipt.state}. {receipt.detail}",
            )
        return self._apply(claim, result, proposal=accepted.proposal)

    def _progress(self, claim, outline, **step):
        try:
            self.store.record_progress(claim, **step)
            outline.refresh()
        except OnboardingConflict:
            # Drain the process output after cancellation; the authority watcher owns its stop.
            return

    def _apply(self, claim, result: ResearchResult, *, proposal=None):
        if result.decision == ResearchDecision.CONTINUE:
            return self.store.checkpoint(claim, message=result.message)
        if result.decision == ResearchDecision.QUESTION:
            return self.store.finish(claim, message=result.message)
        self._guard(claim)
        return self.store.finish(claim, message=result.message, proposal=proposal)
