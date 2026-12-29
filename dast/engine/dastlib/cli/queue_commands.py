"""The operator's view of one run's work queue: its jobs, holds and refused leads.

Not the derived queues an operator fills with `dast state-set --verify-add` and friends. Those name
which kind of follow-up work one verdict owes (`workflow.queue_updates.QUEUE_NAMES`); this is the
single list of everything the run still owes, and what an operator may do to it.
"""

import getpass
import json
import sys

from dastlib.domain import policy
from dastlib.domain.queue_control_models import QueueAction, QueueCommand, QueueRead
from dastlib.workflow import application, run_operations
from dastlib.workflow.errors import JobConflict, JobInvalid, WorkflowRunInvalid, WorkflowRunNotFound


def configure_queue(parser):
    commands = parser.add_subparsers(dest="queue_action", required=True)
    #: Reads first, then the mutations, each named by the vocabulary that owns it.
    paged = (QueueRead.LIST, QueueRead.SHOW)
    addressed = (QueueRead.SHOW, QueueAction.EDIT, QueueAction.CANCEL, QueueAction.DELAY)
    for action in (*QueueRead, *QueueAction):
        child = commands.add_parser(action)
        child.add_argument("run_id")
        if action in addressed:
            child.add_argument("--item-id", required=True)
        if action is QueueAction.RESUME:
            child.add_argument("--hold-id", dest="item_id", required=True)
        if action in paged:
            child.add_argument("--offset", type=int, default=0)
            child.add_argument("--limit", type=int, default=100)
            child.add_argument("--status", default="")
            child.add_argument("--no-planned", dest="include_planned", action="store_false",
                               help="omit work the run owes but has not declared, from items and counts alike")
        elif action is not QueueRead.DESCRIPTOR:
            child.add_argument("--request-id", required=True)
            child.add_argument("--expected-revision", type=int, required=True)
            child.add_argument("--reason", required=True)
        if action is QueueAction.EDIT:
            child.add_argument("--changes", required=True, help="JSON object with editable fields")
        if action is QueueAction.ANNOTATE:
            child.add_argument("--comment", required=True)


def run_queue(args, runtime):
    #: argparse hands back the chosen name; the engine reasons with the member, never the text.
    requested = QueueRead(args.queue_action) if args.queue_action in set(QueueRead) else None
    try:
        if requested is QueueRead.DESCRIPTOR:
            # An operator at a terminal holds every queue capability, so the local descriptor
            # reports them all; which ones an integrator holds is the gateway's question.
            payload = application.queue_descriptor(
                runtime,
                args.run_id,
                capabilities=policy.QUEUE_CAPABILITIES,
                redactor=run_operations.host_redactor(runtime),
            ).model_dump(mode="json")
        elif requested is not None:
            payload = application.query_queue(
                runtime,
                args.run_id,
                redactor=run_operations.host_redactor(runtime),
                offset=args.offset,
                limit=args.limit,
                status=args.status,
                item_id=getattr(args, "item_id", ""),
                include_planned=args.include_planned,
            ).model_dump(mode="json")
        else:
            command = QueueCommand.model_validate(
                {
                    "action": args.queue_action,
                    "request_id": args.request_id,
                    "expected_revision": args.expected_revision,
                    "reason": args.reason,
                    "item_id": getattr(args, "item_id", ""),
                    "comment": getattr(args, "comment", ""),
                    "changes": json.loads(args.changes) if args.queue_action == QueueAction.EDIT else None,
                }
            )
            payload = application.control_queue(
                runtime, args.run_id, command, actor=f"local:{getpass.getuser()}",
                redactor=run_operations.host_redactor(runtime),
            ).model_dump(
                mode="json",
                exclude={"fingerprint"},
            )
    except (ValueError, WorkflowRunInvalid, WorkflowRunNotFound, JobConflict, JobInvalid) as error:
        print(f"queue: {error}", file=sys.stderr)
        return 3
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0
