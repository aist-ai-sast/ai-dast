"""Host research sessions using the scan runner's tools, environment and process supervision."""

import json
import os
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, model_validator

from dastlib import atlassian, message_blocks
from dastlib.claude_backend import prepare_connection
from dastlib.domain.onboarding_models import OnboardingClaim, OnboardingTask
from dastlib.domain.onboarding_resources import OnboardingResource
from dastlib.lookup.registry import configured_sources
from dastlib.onboarding.research_models import (
    NOTES_FILE,
    ProposalText,
    ResearchResult,
    parse_research_result,
    research_result_contract,
    research_target_schema,
)
from dastlib.onboarding.resources import ResourceMount
from dastlib.run import result_correction, runner_host, session_registry, session_sandbox
from dastlib.run.runner_one_shot import ProcessRequest, invoke_process
from dastlib.run.session_messages import SessionInbox
from dastlib.scaffold import scaffold_target_spec
from dastlib.scan_launch import build_correction_input, build_job_launch_command, job_session_id, resolve_scan_cli
from dastlib.scenarios.registry import resolve_spec_model
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow.agent_result_models import AgentResultInvalid


class ResearchSessionError(RuntimeError):
    """Research did not produce a trustworthy structured result."""


#: The claim a research session works under. The hook on its hand-in reads it to judge the drafts as the
#: worker will; no other session carries it.
CLAIM_ENVIRONMENT = "DAST_ONBOARDING_CLAIM"
#: The hook's last refusal, kept in the turn's workspace for a session that ends without handing in.
REFUSAL_FILE = "refused-hand-in.txt"


def draft_repair(drafts: Path) -> str:
    """How a session repairs a refused proposal: in the files, not by writing them again."""
    return (f"Where a file was refused, edit those lines under {drafts}; do not rewrite the file and do not revisit "
            f"your conclusions. Then hand in through {message_blocks.HAND_IN_TOOL} again. When only the operator can "
            "settle a refusal, return a question instead.")


#: Told once per wait: the client reports every repeated call, and a wait can last hours.
WAITS_FOR_MODEL = (
    "The model service is at its limit. The research waits and continues by itself. "
    "If this outlasts the plan's limit, check the account's balance."
)


def _described(call) -> str:
    """One tool call for the operator: its own description, else the tool and the file it works on."""
    given = call.get("input") if isinstance(call.get("input"), dict) else {}
    name = str(call.get("name") or "")
    return str(given.get("description") or f"{name} {os.path.basename(str(given.get('file_path') or ''))}").strip()


class ResearchSessionSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    scan_cli: str = ""
    bwrap: str = ""
    lease_seconds: float = Field(default=90, gt=0, allow_inf_nan=False)
    poll_seconds: float = Field(default=1, gt=0, allow_inf_nan=False)
    stop_grace_seconds: float = Field(default=5, gt=0, allow_inf_nan=False)
    concurrency: int = Field(default=1, ge=1)

    @model_validator(mode="before")
    @classmethod
    def discard_legacy_mounts(cls, value):
        """Old installation files may still name the retired research mount allowlist."""
        if isinstance(value, dict) and "runtime_mounts" in value:
            return {key: item for key, item in value.items() if key != "runtime_mounts"}
        return value


@dataclass(frozen=True)
class ResearchTurn:
    """One turn of research: the claim it works under, where it works, and who judges its answer."""

    claim: OnboardingClaim
    task: OnboardingTask
    workspace: Path
    #: Where the task's targets live between turns.
    drafts: Path
    #: Raises once the turn has lost its authority.
    guard: Callable[[], None]
    resources: tuple[ResourceMount, ...] = ()
    #: Given the answer and the redactor that knows this connection's secrets.
    accept: Callable[[ResearchResult, Callable[[str], str]], object] = lambda result, _redact: result
    #: Told what the session `said`, or what it `did`: one tool call in the words it was described with.
    progress: Callable[..., None] | None = None
    #: Attached credentials: where their records are stored, or why they could not be, never their content.
    credentials: tuple[OnboardingResource, ...] = ()
    #: What the operator writes while the session works.
    inbox: SessionInbox | None = None


class ResearchSession:
    def __init__(
        self, settings: ResearchSessionSettings, *, corpus: Path, redactor: ProjectRedactor,
        execution_profiles=None, org=None, skill_catalog=(), project_root=None, history_dir,
        masked_paths=(),
    ):
        self.settings = settings
        self.corpus = corpus
        self.project_root = Path(project_root) if project_root is not None else corpus.parent.parent
        self.redactor = redactor
        self.execution_profiles = execution_profiles or {}
        self.org = org or {}
        self.skill_catalog = skill_catalog
        #: Where the host keeps model acceptance records; research runs only on an accepted backend.
        self.history_dir = Path(history_dir)
        self.masked_paths = tuple(masked_paths)

    def _launch(self, turn: ResearchTurn, cleanup):
        settings, task, workspace = self.settings, turn.task, turn.workspace
        executable = Path(resolve_scan_cli(settings.scan_cli)).resolve()
        command = build_job_launch_command(
            f"onboarding-{task.id}", workspace.name, task.research_turns + 1,
            scan_cli=str(executable), agent_profile=None,
            result_schema=research_result_contract(create_binding=task.request.create_binding).model_json_schema(),
            prompt_file=str(self.corpus / "onboarding-research.md"),
        )
        # Research reads through `dast lookup` on every backend; the account's own connectors answer only on one.
        command.append("--strict-mcp-config")
        inputs = (mount.source.parent for mount in turn.resources)
        for directory in dict.fromkeys((self.corpus, workspace, turn.drafts, *inputs)):
            command.extend(("--add-dir", str(directory)))
        connection = cleanup.enter_context(prepare_connection(
            self.org, state_directory=workspace, acceptance_directory=self.history_dir,
            inherited=os.environ, redactor=self.redactor, live_input=turn.inbox is not None,
        ))
        writable = [str(workspace), str(turn.drafts)]
        if connection.config_directory:
            writable.append(str(connection.config_directory))
        sandbox = session_sandbox.build(
            command,
            session_sandbox.SessionBoundary(str(self.project_root), str(workspace), self.masked_paths),
            writable_paths=tuple(writable),
            die_with_parent=True,
            bwrap=settings.bwrap,
        )
        environment = {**connection.environment, CLAIM_ENVIRONMENT: turn.claim.model_dump_json()}
        return sandbox.command, replace(connection, environment=environment)

    def investigate(self, turn: ResearchTurn):
        """What `turn.accept` makes of the session's answer."""
        with ExitStack() as cleanup:
            return self._investigate(turn, cleanup)

    def _investigate(self, turn: ResearchTurn, cleanup):
        task = turn.task
        command, connection = self._launch(turn, cleanup)
        target_schema = turn.workspace / "target.schema.json"
        target_schema.write_text(json.dumps(research_target_schema(resolve_spec_model(task.request.target_kind))))
        packet = json.dumps(
            {
                "request": task.request.model_dump(mode="json", exclude={"prompt"}),
                "target_scaffold": scaffold_target_spec(
                    "replace-me", scenario_type=task.request.target_kind, integration=task.request.create_binding,
                ),
                "target_schema": str(target_schema),
                "drafts_directory": str(turn.drafts),
                "proposal_schema": ProposalText.model_json_schema(),
                "skill_catalog": self.skill_catalog,
                "installation": {
                    "tracker_site_configured": bool(atlassian.site_url(self.org)),
                    "lookup_sources": [
                        {"name": source.name, "site": source.site, "query_language": source.query_language}
                        for source in configured_sources(self.org)
                    ],
                },
                "notes_file": str(turn.drafts / NOTES_FILE),
                "published_targets": [target.model_dump(mode="json") for target in task.published_targets],
                "execution_profiles": self.execution_profiles,
                "preparation": [item.model_dump(mode="json") for item in task.preparation],
                "resources": [
                    {**mount.resource.model_dump(mode="json"), "path": str(mount.source),
                     "recipe_path": mount.destination} for mount in turn.resources
                ],
                "credentials": [
                    resource.model_dump(mode="json", include={"name", "provenance", "credential_refs", "problem"})
                    for resource in turn.credentials
                ],
                # A settled turn is told by its message; one cut short left only its progress. What arrived after
                # the turn was claimed reaches the session through its inbox.
                "conversation": [message.model_dump(mode="json", exclude={"progress"} if message.body else None)
                                 for message in task.read_messages],
            },
            ensure_ascii=False,
        )
        def accept_result(raw):
            result = parse_research_result(
                connection.redact.payload(raw), create_binding=task.request.create_binding,
            )
            turn.guard()
            return turn.accept(result, connection.redact)

        def launch(argv, instruction):
            return self._invoke(turn, argv, connection, instruction)

        outcome = launch(command, packet)
        if outcome.structured_output is None:
            refused = turn.workspace / REFUSAL_FILE
            reason = f"; its last hand-in was refused: {refused.read_text()}" if refused.exists() else ""
            raise ResearchSessionError(connection.redact(outcome.detail + reason))
        try:
            return accept_result(outcome.structured_output)
        except AgentResultInvalid as error:
            refusal = connection.redact(str(error))
        corrected = result_correction.correct_in_session(
            command=command, refusal=refusal, launch=launch, accept=accept_result,
            invalid_result=(AgentResultInvalid,),
            compose=partial(build_correction_input, repair=draft_repair(turn.drafts)),
        )
        if not corrected.accepted:
            raise AgentResultInvalid(connection.redact(
                f"{refusal}; then after correction: {corrected.refusal}"
            ))
        return corrected.value

    def _invoke(self, turn: ResearchTurn, command, connection, packet):
        task, workspace, progress = turn.task, turn.workspace, turn.progress
        turn.guard()
        run_id = f"onboarding-{task.id}"
        identity = job_session_id(run_id, workspace.name, task.research_turns + 1)

        waiting = False

        def record(line):
            nonlocal waiting
            if progress is None:
                return
            try:
                event = json.loads(line)
            except ValueError:
                return
            if not isinstance(event, dict):
                return
            if message_blocks.capacity_refusal(event) and not waiting:
                waiting = True
                progress(said=WAITS_FOR_MODEL)
            if event.get("type") == message_blocks.EventType.ASSISTANT:
                waiting = False
                for block in message_blocks.content_blocks(event):
                    kind = block.get("type")
                    if kind == message_blocks.BlockType.TOOL_USE and block.get("name") != message_blocks.HAND_IN_TOOL:
                        progress(did=_described(block))
                    elif kind == message_blocks.BlockType.TEXT and str(block.get(kind) or "").strip():
                        progress(said=block[kind])

        request = ProcessRequest(
            command=list(command), project_root=str(self.project_root), instruction=packet,
            attribution=session_registry.SessionAttribution(job_id=workspace.name, attempt=task.research_turns + 1),
            grace_seconds=self.settings.stop_grace_seconds,
            poll_seconds=min(self.settings.poll_seconds, self.settings.lease_seconds / 3), inbox=turn.inbox,
        )
        with runner_host.open_session_log(run_id, workspace.name) as log:
            outcome = invoke_process(
                request, connection, log,
                register=partial(session_registry.register, str(workspace.parent.parent), run_id, session_id=identity),
                requested=lambda: turn.guard() or False, record=record,
            )
        turn.guard()
        return outcome
