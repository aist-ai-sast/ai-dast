"""Host research sessions using the scan runner's tools, environment and process supervision."""

import json
import os
from collections.abc import Callable
from contextlib import ExitStack
from functools import partial
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, model_validator

from dastlib import atlassian, message_blocks
from dastlib.claude_backend import prepare_connection
from dastlib.domain.onboarding_models import OnboardingTask
from dastlib.onboarding.research_models import ResearchResult, research_result_contract
from dastlib.onboarding.resources import ResourceMount
from dastlib.run import result_correction, runner_host, session_registry, session_sandbox
from dastlib.run.runner_one_shot import ProcessRequest, invoke_process
from dastlib.scaffold import scaffold_target_spec
from dastlib.scan_launch import build_job_launch_command, job_session_id, resolve_scan_cli
from dastlib.scenarios.registry import resolve_spec_model
from dastlib.secret_scrub import ProjectRedactor, redact_payload
from dastlib.workflow.agent_result_models import AgentResultInvalid
from dastlib.workflow.agent_result_validation import parse_structured_result


class ResearchSessionError(RuntimeError):
    """Research did not produce a trustworthy structured result."""


ResearchResultInvalid = AgentResultInvalid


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


class ResearchSession:
    def __init__(
        self, settings: ResearchSessionSettings, *, corpus: Path, redactor: ProjectRedactor,
        execution_profiles=None, org=None, skill_catalog=(), project_root=None, history_dir,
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

    def _launch(self, task: OnboardingTask, workspace: Path, resources: tuple[ResourceMount, ...], cleanup):
        settings = self.settings
        executable = Path(resolve_scan_cli(settings.scan_cli)).resolve()
        command = build_job_launch_command(
            f"onboarding-{task.id}", workspace.name, task.research_turns + 1,
            scan_cli=str(executable), agent_profile=None,
            result_schema=research_result_contract(
                resolve_spec_model(task.request.target_kind), create_binding=task.request.create_binding,
            ).model_json_schema(),
            prompt_file=str(self.corpus / "onboarding-research.md"),
        )
        for directory in dict.fromkeys((str(self.corpus), str(workspace), *(str(m.source.parent) for m in resources))):
            command.extend(("--add-dir", directory))
        connection = cleanup.enter_context(prepare_connection(
            self.org, state_directory=workspace, acceptance_directory=self.history_dir,
            inherited=os.environ, confined=False, redactor=self.redactor,
        ))
        writable = [str(workspace)]
        if connection.config_directory:
            writable.append(str(connection.config_directory))
        sandbox = session_sandbox.build(
            command,
            project_root=str(self.project_root),
            note_dir=str(workspace),
            writable_paths=tuple(writable),
            die_with_parent=True,
            clear_environment=False,
            bwrap=settings.bwrap,
        )
        return sandbox.command, connection

    def investigate(
        self,
        task: OnboardingTask,
        workspace: Path,
        *,
        guard: Callable[[], None],
        resources: tuple[ResourceMount, ...] = (),
        accept: Callable[[ResearchResult], object] | None = None,
        progress: Callable[[str], None] | None = None,
    ):
        with ExitStack() as cleanup:
            return self._investigate(task, workspace, guard=guard, resources=resources, cleanup=cleanup,
                                     accept=accept, progress=progress)

    def _investigate(self, task, workspace, *, guard, resources, cleanup, accept, progress):
        command, connection = self._launch(task, workspace, resources, cleanup)
        packet = json.dumps(
            {
                "request": task.request.model_dump(mode="json", exclude={"prompt"}),
                "target_scaffold": scaffold_target_spec(
                    "replace-me", scenario_type=task.request.target_kind, integration=task.request.create_binding,
                ),
                "skill_catalog": self.skill_catalog,
                "installation": {"tracker_site_configured": bool(atlassian.site_url(self.org))},
                "research_notes": task.research_notes,
                "published_targets": [target.model_dump(mode="json") for target in task.published_targets],
                "execution_profiles": self.execution_profiles,
                "preparation": [item.model_dump(mode="json") for item in task.preparation],
                "resources": [
                    {**mount.resource.model_dump(mode="json"), "path": str(mount.source),
                     "recipe_path": mount.destination} for mount in resources
                ],
                "conversation": [message.model_dump(mode="json") for message in task.messages],
            },
            ensure_ascii=False,
        )
        result_model = research_result_contract(
            resolve_spec_model(task.request.target_kind), create_binding=task.request.create_binding,
        )

        def accept_result(raw):
            envelope = parse_structured_result(
                result_model, redact_payload(raw, connection.redact), contract_name="target-onboarding", extra=None,
            )
            guard()
            return accept(envelope.result) if accept is not None else envelope.result

        def launch(argv, instruction):
            return self._invoke(task, workspace, argv, connection, instruction, guard, progress)

        outcome = launch(command, packet)
        if outcome.structured_output is None:
            raise ResearchSessionError(connection.redact(outcome.detail))
        try:
            return accept_result(outcome.structured_output)
        except AgentResultInvalid as error:
            refusal = connection.redact(str(error))
        corrected = result_correction.correct_in_session(
            command=command, refusal=refusal, launch=launch, accept=accept_result,
            invalid_result=(AgentResultInvalid,),
        )
        if not corrected.accepted:
            raise ResearchResultInvalid(connection.redact(
                f"{refusal}; then after correction: {corrected.refusal}"
            ))
        return corrected.value

    def _invoke(self, task, workspace, command, connection, packet, guard, progress):
        guard()
        run_id = f"onboarding-{task.id}"
        identity = job_session_id(run_id, workspace.name, task.research_turns + 1)

        def record(line):
            if progress is None:
                return
            try:
                event = json.loads(line)
            except ValueError:
                return
            if isinstance(event, dict) and event.get("type") == message_blocks.EventType.ASSISTANT:
                for block in message_blocks.content_blocks(event):
                    kind = block.get("type")
                    if kind in {message_blocks.BlockType.TEXT, message_blocks.BlockType.THINKING}:
                        text = block.get(kind)
                        if isinstance(text, str) and text.strip():
                            progress(text)

        request = ProcessRequest(
            command=list(command), project_root=str(self.project_root), instruction=packet,
            attribution=session_registry.SessionAttribution(job_id=workspace.name, attempt=task.research_turns + 1),
            grace_seconds=self.settings.stop_grace_seconds,
            poll_seconds=min(self.settings.poll_seconds, self.settings.lease_seconds / 3),
        )
        with runner_host.open_session_log(run_id, workspace.name) as log:
            outcome = invoke_process(
                request, connection, log,
                register=partial(session_registry.register, str(workspace.parent.parent), run_id, session_id=identity),
                requested=lambda: guard() or False, record=record,
            )
        guard()
        return outcome
