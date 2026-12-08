"""A real model, through the real client, waits for its own background command and answers with its output.

The client is what wakes a session when its background work ends, whatever model serves it, so this is the
behaviour a job relies on when it declares an interim wait instead of answering early. The launch command,
the agent contract, the backend connection and the session supervisor are the product's own.
"""

import datetime
import os
import shutil
import uuid
from functools import partial
from pathlib import Path

import pytest
from dastlib import claude_backend, scan_launch
from dastlib.domain.workflow_models import AgentOutcome
from dastlib.model_acceptance_probes import ProbeResult
from dastlib.run import runner_one_shot, session_registry

#: Read at collection: the suite clears every `DAST_*` variable before each test runs.
LIVE_MODEL = os.environ.get("DAST_LIVE_MODEL", "")
LIVE_PROVIDER = os.environ.get("DAST_LIVE_MODEL_PROVIDER", "ollama")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.live_model,
    pytest.mark.skipif(not LIVE_MODEL, reason="requires an explicitly selected model backend"),
]

REPO_ROOT = Path(__file__).resolve().parents[2]
RUN_ID = "live-session-wait"
#: How long the background command runs: longer than several turns of a slow local model, so its output can
#: only reach the answer through a declared wait and the client's wake-up.
COMMAND_SECONDS = 240


def _connection(state_directory):
    org = {"claude": {"backend": "acceptance", "backends": {"acceptance": {
        "base_url": os.environ.get("ANTHROPIC_BASE_URL") or "http://localhost:11434",
        "model": LIVE_MODEL,
        "provider": LIVE_PROVIDER,
    }}}}
    return claude_backend.prepare_connection(
        org, state_directory=state_directory, inherited=os.environ, confined=False, redactor=lambda value: value,
        acceptance_directory=None,  # this case measures the backend, as the acceptance probes do
    )


def _run(tmp_path, *, declared_wait):
    """Run one live session over a long background command; return its outcome and its result outcomes."""
    marker = "LIVE-MARKER-" + uuid.uuid4().hex[:8]
    deadline = (datetime.datetime.now(datetime.UTC) + datetime.timedelta(minutes=20)).isoformat()
    command = scan_launch.build_job_launch_command(
        RUN_ID, "job", 1, scan_cli=shutil.which("claude") or "claude", agent_profile=None,
        result_schema=ProbeResult.model_json_schema(),
        prompt_file=str(REPO_ROOT / ".claude" / "commands" / "dast-agent-execution.md"),
    )
    how = ("Do not poll it and do not sleep in the foreground: wait for it as the rules for your own background "
           f"work say, with the deadline {deadline} and the description `marker command`.\n"
           if declared_wait else "Wait for it in whichever way the rules allow.\n")
    instruction = (
        "This assignment measures one command that takes a while.\n"
        f"1. Start `sleep {COMMAND_SECONDS}; echo {marker}` with the Bash tool, running it in the background.\n"
        f"2. {how}"
        "3. When it has ended, return `completed` with `detail` set to the exact line it printed.\n"
    )
    request = runner_one_shot.ProcessRequest(
        command=command, project_root=str(tmp_path), instruction=instruction,
        attribution=session_registry.SessionAttribution(job_id="job", attempt=1),
        grace_seconds=30, poll_seconds=1, wait_ceiling_seconds=1800,
    )
    (tmp_path / "state").mkdir()
    with _connection(tmp_path / "state") as connection, (tmp_path / "stream.jsonl").open("w") as log:
        outcome = runner_one_shot.invoke_process(
            request, connection, log,
            register=partial(session_registry.register, str(tmp_path), RUN_ID, session_id="session"),
            requested=lambda: False,
        )
    receipts = session_registry.lookup(str(tmp_path), RUN_ID, session_id="session").terminal_responses
    outcomes = [(receipt.event.get("structured_output") or {}).get("outcome") for receipt in receipts]
    stream = (tmp_path / "stream.jsonl").read_text(encoding="utf-8")
    assert outcome.structured_output is not None, f"{outcome.detail}; results {outcomes}; stream tail {stream[-2000:]}"
    return outcome, outcomes, marker


def test_live_model_answers_with_the_output_of_its_long_background_command(tmp_path):
    """However the model chooses to wait, the job settles on an answer that carries the command's output."""
    outcome, _outcomes, marker = _run(tmp_path, declared_wait=False)

    assert outcome.structured_output["outcome"] == AgentOutcome.COMPLETED
    assert marker in outcome.structured_output["detail"], outcome.structured_output


def test_live_model_declares_a_wait_and_the_client_wakes_it_with_the_output(tmp_path):
    """A declared wait keeps the session until its work ends; the client's wake-up delivers the output."""
    outcome, outcomes, marker = _run(tmp_path, declared_wait=True)

    assert AgentOutcome.WAITING in outcomes, f"the model answered without declaring its wait: {outcomes}"
    assert outcome.structured_output["outcome"] == AgentOutcome.COMPLETED
    assert marker in outcome.structured_output["detail"], outcome.structured_output
