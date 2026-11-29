"""Confined model transport, sharing the scan runner's protocol and process supervision."""

import json
import os
import subprocess
import threading
import uuid
from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from dastlib import atlassian
from dastlib.claude_backend import prepare_connection
from dastlib.domain.onboarding_models import OnboardingTask
from dastlib.onboarding.research_models import ResearchResult, research_result_contract
from dastlib.onboarding.resources import ResourceMount
from dastlib.run import result_correction, runner_host, session_sandbox
from dastlib.run.runner_models import SessionOutcome
from dastlib.run.runner_one_shot import (
    THREAD_DRAIN_SECONDS,
    OneShotStream,
    consume_process_output,
    feed_one_shot_packet,
)
from dastlib.scaffold import scaffold_target_spec
from dastlib.scan_launch import resolve_scan_cli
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
    runtime_mounts: tuple[str, ...] = (
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/etc/ssl",
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/nsswitch.conf",
        "/etc/ld.so.cache",
    )


class ResearchSession:
    def __init__(
        self, settings: ResearchSessionSettings, *, corpus: Path, redactor: ProjectRedactor,
        execution_profiles=None, org=None, skill_catalog=(),
    ):
        self.settings = settings
        self.corpus = corpus
        self.redactor = redactor
        self.execution_profiles = execution_profiles or {}
        self.org = org or {}
        self.skill_catalog = skill_catalog

    def _launch(self, task: OnboardingTask, workspace: Path, resources: tuple[ResourceMount, ...], cleanup):
        settings = self.settings
        executable = Path(resolve_scan_cli(settings.scan_cli)).resolve()
        tools = "Read,Grep,Glob,WebFetch"
        command = [
            str(executable),
            "-p",
            "--session-id",
            str(uuid.uuid4()),
            "--output-format",
            "stream-json",
            "--verbose",
            "--restricted",
            "--setting-sources",
            "",
            "--strict-mcp-config",
            "--mcp-config",
            '{"mcpServers":{}}',
            "--tools",
            tools,
            "--allowedTools",
            tools,
            "--add-dir",
            "/corpus",
            "--json-schema",
            json.dumps(research_result_contract(
                resolve_spec_model(task.request.target_kind), create_binding=task.request.create_binding,
            ).model_json_schema()),
            "--append-system-prompt-file",
            "/corpus/onboarding-research.md",
        ]
        if resources:
            command.extend(("--add-dir", "/resources"))
        bindings = [(path, path) for path in settings.runtime_mounts if Path(path).exists()]
        bindings.extend(
            (
                (str(executable), str(executable)),
                (str(self.corpus), "/corpus"),
            )
        )
        bindings.extend((str(mount.source), mount.destination) for mount in resources)
        home = workspace / "home"
        home.mkdir(mode=0o700)
        connection = cleanup.enter_context(prepare_connection(
            self.org, state_directory=workspace, inherited=os.environ, confined=True, redactor=self.redactor,
        ))
        command.extend(connection.arguments)
        environment = connection.environment
        environment.update(HOME=str(home), PATH="/usr/local/bin:/usr/bin:/bin", LANG="C.UTF-8")
        writable = [str(workspace)]
        if connection.config_directory:
            auth = connection.config_directory
            writable.append(str(auth))
            command.extend(("--disallowedTools", f"Read(/{auth}/**)"))
        sandbox = session_sandbox.build(
            command,
            project_root=str(workspace),
            note_dir=str(workspace),
            read_only_bindings=bindings,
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
    ):
        with ExitStack() as cleanup:
            return self._investigate(task, workspace, guard=guard, resources=resources, cleanup=cleanup, accept=accept)

    def _investigate(self, task, workspace, *, guard, resources, cleanup, accept):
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
                "granted_access": task.access.model_dump(mode="json"),
                "preparation": [item.model_dump(mode="json") for item in task.preparation],
                "resources": [
                    {**mount.resource.model_dump(mode="json"), "path": mount.destination} for mount in resources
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
            return self._invoke(task, workspace, argv, connection, instruction, guard)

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

    def _invoke(self, task, workspace, command, connection, packet, guard):
        guard()
        redact = connection.redact
        stream = OneShotStream(redact)
        with runner_host.open_session_log(f"onboarding-{task.id}", workspace.name) as log:
            process = subprocess.Popen(
                command,
                cwd=workspace,
                env=connection.environment,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                start_new_session=True,
            )
            stopped = threading.Event()
            monitor = threading.Thread(target=self._guard_process, args=(process, stream, guard, stopped), daemon=True)
            writer = threading.Thread(target=feed_one_shot_packet, args=(process, packet, stream), daemon=True)
            monitor.start()
            writer.start()
            try:

                def record(line):
                    log.write(line + "\n")
                    log.flush()

                consume_process_output(process, stream, record, identity=f"onboarding {task.id}")
                status = process.wait()
            finally:
                stopped.set()
                if process.poll() is None:
                    runner_host.stop_owned_process(
                        process, grace_seconds=self.settings.stop_grace_seconds, poll_seconds=self.settings.poll_seconds
                    )
                monitor.join(timeout=THREAD_DRAIN_SECONDS)
                writer.join(timeout=THREAD_DRAIN_SECONDS)
        guard()
        result, error = stream.settle(status)
        return SessionOutcome(status, result, redact(error), protocol_conflict=stream.conflicting_terminals,
                              launch_refused=stream.launch_refused)

    def _guard_process(self, process, stream, guard, stopped):
        while not stopped.wait(min(self.settings.poll_seconds, self.settings.lease_seconds / 3)):
            if process.poll() is not None:
                return
            try:
                guard()
            except Exception:  # noqa: BLE001 — losing authority must terminate the namespace
                stream.note_stream_failure("research authority was lost; the session was stopped")
                runner_host.stop_owned_process(
                    process, grace_seconds=self.settings.stop_grace_seconds, poll_seconds=self.settings.poll_seconds
                )
                return
            if stream.terminal is not None:
                runner_host.watch_for_stop(
                    process=process,
                    sentinel_path="",
                    requested=lambda: True,
                    grace_seconds=self.settings.stop_grace_seconds,
                    poll_seconds=self.settings.poll_seconds,
                )
                return
