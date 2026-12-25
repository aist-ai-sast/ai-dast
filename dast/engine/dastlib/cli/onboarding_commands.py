"""Host commands over the same durable onboarding state as the gateway: the worker, recovery, and the ones a
research session runs under its claim."""

import json
import os
import sys
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from dastlib.domain.onboarding_models import OnboardingClaim, OnboardingState
from dastlib.domain.onboarding_resources import ResourceKind, ResourceUploadCommand, ResourceUploadInput
from dastlib.gateway.integrators import check_onboarding_access
from dastlib.hook_payload import HookPayload, denial
from dastlib.onboarding.admission import ProposalAdmission
from dastlib.onboarding.research_models import parse_research_result
from dastlib.onboarding.research_session import CLAIM_ENVIRONMENT, REFUSAL_FILE, draft_repair
from dastlib.onboarding.resources import ResourceStore
from dastlib.onboarding.runtime import publisher_for_runtime
from dastlib.onboarding.store import turn_workspace
from dastlib.onboarding.worker import OnboardingWorker
from dastlib.session_pool import SessionPool
from dastlib.workflow.agent_result_models import AgentResultInvalid


class OnboardingAction(StrEnum):
    """The `dast onboarding` subcommands; `_SUBCOMMANDS` declares and runs one per member."""

    PUBLISH_PENDING = "publish-pending"
    WORK = "work"
    ATTACH = "attach"
    START_DRAFT = "start-draft"
    CHECK_HAND_IN = "check-hand-in"


@dataclass(frozen=True, slots=True)
class _Subcommand:
    help: str
    run: Callable
    #: Declares the subcommand's own arguments; `None` for one that takes none.
    configure: Callable | None = None


def configure_onboarding(parser):
    commands = parser.add_subparsers(dest="onboarding_action", required=True)
    for action in OnboardingAction:
        subcommand = _SUBCOMMANDS[action]
        child = commands.add_parser(action, help=subcommand.help)
        if subcommand.configure is not None:
            subcommand.configure(child)


def run_onboarding(args, runtime):
    return _SUBCOMMANDS[OnboardingAction(args.onboarding_action)].run(args, runtime)


def _task_arguments(parser):
    """What every change to one task names: the task, its owner, and the revision it was read at."""
    parser.add_argument("task_id")
    parser.add_argument("--owner", required=True)
    parser.add_argument("--request-id", required=True)
    parser.add_argument("--expected-revision", required=True, type=int)


def _attach_arguments(parser):
    _task_arguments(parser)
    parser.add_argument("--file", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--kind", required=True, choices=list(ResourceKind))
    parser.add_argument("--provenance", default="")
    parser.add_argument("--replaces", default="", help="replace an attachment in this conversation")


def _claimed_research(runtime):
    """The research turn whose session runs this command."""
    claim = OnboardingClaim.model_validate_json(os.environ[CLAIM_ENVIRONMENT])
    admission = ProposalAdmission(runtime, publisher_for_runtime(runtime))
    return admission, claim, admission.store.held_task(claim)


def _check_hand_in(_args, runtime):
    """The `PreToolUse` hook on a research session's hand-in: every refusal goes back while the session can fix it.

    The worker judges the same result again when the session ends, so a claim that no longer holds, or a hook
    that could not run, lets the hand-in through to that decision.
    """
    admission, claim, task = _claimed_research(runtime)
    refused = turn_workspace(runtime.layout, task, claim) / REFUSAL_FILE
    try:
        result = parse_research_result(
            HookPayload.read(sys.stdin).tool_input, create_binding=task.request.create_binding,
        )
        admission.admit(claim, result, redact=admission.store.redactor)
    except AgentResultInvalid as error:
        refusal = admission.store.redactor(str(error))
        refused.write_text(refusal)
        print(denial(f"This result was not handed in:\n{refusal}\n\n{draft_repair(admission.drafts_directory(task))}"))
    else:
        refused.unlink(missing_ok=True)
    return 0


def _start_draft_arguments(parser):
    parser.add_argument("target")


def _start_draft(args, runtime):
    """Give the research session an editable copy of an existing target."""
    admission, _claim, task = _claimed_research(runtime)
    try:
        print(admission.start_draft(task, args.target))
    except ValueError as error:
        print(admission.store.redactor(str(error)), file=sys.stderr)
        return 1
    return 0


def _work_arguments(parser):
    parser.add_argument("--once", action="store_true", help="process one research turn and current publications")


def _check_owner(args, runtime):
    with runtime.open_connection() as connection:
        check_onboarding_access(connection, integrator_id=int(args.owner), now=runtime.now())


def _attach(args, runtime):
    publisher = publisher_for_runtime(runtime)
    _check_owner(args, runtime)
    with open(args.file, "rb") as stream:
        resource, task = ResourceStore(publisher.store).attach(
            args.owner,
            args.task_id,
            ResourceUploadCommand(
                request_id=args.request_id,
                expected_revision=args.expected_revision,
                values=ResourceUploadInput(
                    name=args.name, kind=args.kind, provenance=args.provenance, replaces=args.replaces
                ),
            ),
            stream=stream,
        )
    print(json.dumps({"resource": resource.model_dump(mode="json"), "task_id": task.id, "revision": task.revision}))
    return 0


def _publish_pending(_args, runtime):
    publisher = publisher_for_runtime(runtime)
    results = []
    for task in publisher.pending():
        result = publisher.publish(task.owner, task.id)
        results.append({"task_id": result.id, "state": result.state, "error": result.publication_error})
    print(json.dumps(results))
    return 1 if any(result["state"] != OnboardingState.PUBLISHED for result in results) else 0


def _work(args, runtime):
    worker = OnboardingWorker(runtime)
    if args.once:
        task = worker.run_once()
        publications = [worker.publisher.publish(task.owner, task.id) for task in worker.publisher.pending()]
        results = ([task] if task else []) + publications
        print(json.dumps([{"task_id": result.id, "state": result.state} for result in results]))
        return int(any(result.state == OnboardingState.FAILED or result.publication_error for result in results))
    with SessionPool(worker.settings.concurrency) as pool:
        try:
            while not worker.stopping.is_set():
                while pool.can_start():
                    pool.submit(job_id=uuid.uuid4().hex, attempt=1, function=worker.run_once)
                for completion in pool.wait(timeout=worker.settings.poll_seconds):
                    if completion.error is not None:
                        raise completion.error
                for task in worker.publisher.pending():
                    worker.publisher.publish(task.owner, task.id)
                worker.stopping.wait(worker.settings.poll_seconds)
        finally:
            worker.stopping.set()
    return 0


_SUBCOMMANDS = {
    OnboardingAction.PUBLISH_PENDING: _Subcommand(
        "resume approved publications; no investigation or approval is implied", _publish_pending
    ),
    OnboardingAction.WORK: _Subcommand("process research turns and approved publications", _work, _work_arguments),
    OnboardingAction.ATTACH: _Subcommand(
        "attach a host-provided file to an authorized conversation", _attach, _attach_arguments
    ),
    OnboardingAction.START_DRAFT: _Subcommand(
        "copy an existing target into this research turn's drafts", _start_draft, _start_draft_arguments
    ),
    OnboardingAction.CHECK_HAND_IN: _Subcommand(
        "judge a research session's result before it is handed in (the hook runs this)", _check_hand_in
    ),
}
