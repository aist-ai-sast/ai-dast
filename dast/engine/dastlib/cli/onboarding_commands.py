"""Operator recovery commands over the same durable onboarding state as the gateway."""

import json
import sys
import uuid

from dastlib.domain.onboarding_models import OnboardingState, TaskAccess
from dastlib.domain.onboarding_resources import ResourceInput, ResourceKind, ResourceUploadCommand
from dastlib.gateway.integrators import check_onboarding_access
from dastlib.onboarding.resources import ResourceStore
from dastlib.onboarding.runtime import publisher_for_runtime
from dastlib.onboarding.worker import OnboardingWorker
from dastlib.session_pool import SessionPool


def configure_onboarding(parser):
    commands = parser.add_subparsers(dest="onboarding_action", required=True)
    commands.add_parser("publish-pending", help="resume approved publications; no investigation or approval is implied")
    worker = commands.add_parser("work", help="process research turns and approved publications")
    worker.add_argument("--once", action="store_true", help="process one research turn and current publications")
    attach = commands.add_parser("attach", help="attach a host-provided file to an authorized conversation")
    attach.add_argument("task_id")
    attach.add_argument("--owner", required=True)
    attach.add_argument("--request-id", required=True)
    attach.add_argument("--expected-revision", required=True, type=int)
    attach.add_argument("--file", required=True)
    attach.add_argument("--name", required=True)
    attach.add_argument("--kind", required=True, choices=list(ResourceKind))
    attach.add_argument("--provenance", default="")
    attach.add_argument("--replaces", default="", help="replace an attachment in this conversation")
    grant = commands.add_parser(
        "grant", help="replace this task's host-authorized access with TaskAccess JSON from stdin"
    )
    grant.add_argument("task_id")
    grant.add_argument("--owner", required=True)
    grant.add_argument("--request-id", required=True)
    grant.add_argument("--expected-revision", required=True, type=int)


def run_onboarding(args, runtime):
    if args.onboarding_action == "work":
        return _work(args, runtime)
    publisher = publisher_for_runtime(runtime)
    if args.onboarding_action == "grant":
        with runtime.open_connection() as connection:
            check_onboarding_access(connection, integrator_id=int(args.owner), now=runtime.now())
        access = TaskAccess.model_validate_json(sys.stdin.read())
        task = publisher.store.grant_access(
            args.owner, args.task_id, args.request_id, expected_revision=args.expected_revision, access=access
        )
        print(json.dumps({"task_id": task.id, "revision": task.revision}))
        return 0
    if args.onboarding_action == "attach":
        with runtime.open_connection() as connection:
            check_onboarding_access(connection, integrator_id=int(args.owner), now=runtime.now())
        with open(args.file, "rb") as stream:
            resource, task = ResourceStore(publisher.store).attach(
                args.owner,
                args.task_id,
                ResourceUploadCommand(
                    request_id=args.request_id,
                    expected_revision=args.expected_revision,
                    values=ResourceInput(
                        name=args.name, kind=args.kind, provenance=args.provenance, replaces=args.replaces
                    ),
                ),
                stream=stream,
            )
        print(json.dumps({"resource": resource.model_dump(mode="json"), "task_id": task.id, "revision": task.revision}))
        return 0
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
