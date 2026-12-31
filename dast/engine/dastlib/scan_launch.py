"""Build host-session scan launch commands."""

from __future__ import annotations

import json
import os
import shutil
import uuid

from dastlib.domain.workflow_models import AskedAgain

# Fixed launch grants for autonomous sessions. Project settings may add grants; only
# `permissions.deny` is an absolute prohibition. Tenant readers are intentionally absent.
ALLOWED_TOOLS = [
    "Task", "Bash", "Read", "Grep", "Glob", "Write", "Edit", "WebFetch", "Monitor",
]

# Stream JSON requires verbose mode; prompts for this long-lived launcher travel over stdin.
LAUNCH_FLAGS = [
    "--input-format", "stream-json", "--output-format", "stream-json", "--verbose",
    "--allowedTools", ",".join(ALLOWED_TOOLS),
]

#: Lets a one-shot session take messages while it works and tell when it reads each.
LIVE_INPUT_FLAGS = ("--input-format", "stream-json", "--replay-user-messages")

#: How the client is told which session it opens or continues; a launched process is recognised by them.
SESSION_FLAG = "--session-id"
RESUME_FLAG = "--resume"

AGENT_EXECUTION_PROMPT = ".claude/commands/dast-agent-execution.md"


SCAN_CLI_NAME = "claude"
SCAN_CLI_ENV = "DAST_SCAN_CLI"


class ScanCliUnavailable(RuntimeError):
    """No scan CLI to launch. Carries what was looked for, so the fix is obvious from the message."""


def resolve_scan_cli(explicit: str = "") -> str:
    """Absolute path to the CLI that runs an autonomous scan session.

    Resolved rather than assumed, for the reason the AWS-CLI keepalive already learned the hard way:
    a systemd unit resolves no PATH, and this CLI's location depends on the install method (a
    per-user install under the operator's home, a system-wide one). A bare `claude` in the argv
    therefore works when a human runs the command by hand and fails with `FileNotFoundError` under
    the service — per run, after the gateway has already admitted it.

    Precedence: an explicitly configured path (the deployment passes the one it discovered on the
    host), then `DAST_SCAN_CLI`, then a PATH lookup. A configured path that is not executable is an
    error rather than a silent fall-through to PATH: it means the deployment's assumption is stale,
    and quietly running some other binary would hide that.
    """
    candidate = explicit or os.environ.get(SCAN_CLI_ENV, "")
    if candidate:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
        raise ScanCliUnavailable(
            f"configured scan CLI {candidate!r} is not an executable file "
            f"(from {'--scan-cli' if explicit else SCAN_CLI_ENV})"
        )
    discovered = shutil.which(SCAN_CLI_NAME)
    if discovered:
        return discovered
    raise ScanCliUnavailable(
        f"no {SCAN_CLI_NAME!r} executable on PATH and no explicit path configured; "
        f"set {SCAN_CLI_ENV} or pass --scan-cli with the absolute path"
    )


def session_id(run_id: str) -> str:
    """The run's deterministic CLI session identity, for gateway and operator-created run ids alike.

    Something on argv must name the run, and the instruction is not on argv.
    `_process_is_the_session_for` reads this back out of `/proc` to tell this run's session from a
    stranger that inherited its pid, and that decision arms a signal at a process group.

    Claude requires a UUID, while an engine run id is the plain identifier accepted by bootstrap. The UUID
    is therefore a deterministic transport identity derived from that one durable run id.
    """
    try:
        return str(uuid.UUID(run_id))
    except (ValueError, AttributeError, TypeError):
        return str(uuid.uuid5(uuid.NAMESPACE_URL, f"dast-run:{run_id}"))


def job_session_id(run_id: str, job_id: str, attempt) -> str:
    """The CLI session id for ONE unit of a run's work: this job, this attempt.

    Derived in the run's OWN uuid namespace, so a session's identity still says which run it belongs to
    while no two attempts share one. A single id per run cannot serve here: the runner launches a
    session per job, and two live sessions carrying the same `--session-id` would make the runner's
    identity check — which arms a signal at a process group — answer yes for either of them.
    """
    return str(uuid.uuid5(uuid.UUID(session_id(run_id)), f"{job_id}#{attempt}"))


def build_job_launch_command(
    run_id: str,
    job_id: str,
    attempt,
    *,
    scan_cli: str,
    agent_profile: str | None,
    result_schema,
    prompt_file: str = AGENT_EXECUTION_PROMPT,
) -> list[str]:
    """The one-shot argv and host tool policy for a prepared session.

    `stream-json` rather than `json`: the runner publishes each complete event as the session produces it,
    so an operator sees a multi-hour check's narration while it runs instead of at its exit. The CLI refuses
    that format under `-p` without `--verbose`.
    """
    if agent_profile == "" or not isinstance(result_schema, dict) or not result_schema:
        raise ValueError("a job launch needs its resolved agent profile and result schema")
    return [
        scan_cli,
        "-p",
        SESSION_FLAG,
        job_session_id(run_id, job_id, attempt),
        *(["--agent", agent_profile] if agent_profile is not None else []),
        "--output-format",
        "stream-json",
        "--verbose",
        "--allowedTools",
        ",".join(ALLOWED_TOOLS),
        "--json-schema",
        json.dumps(result_schema, sort_keys=True, separators=(",", ":")),
        "--append-system-prompt-file",
        prompt_file,
    ]


def build_job_input(agent_input: str) -> str:
    """The sole ordinary-stdin message supplied to a one-shot job session.

    A packet carrying `methodology_invocation` opens the message with those lines, one per skill. The
    runtime expands a slash command only at the start of a message, and expansion is what substitutes
    the skill's declared arguments — so the position is the mechanism, not formatting.
    """
    if not isinstance(agent_input, str) or not agent_input.strip():
        raise ValueError("a job launch needs its prepared AGENT_INPUT")
    packet = json.loads(agent_input)
    declared = (packet.get("methodology_invocation") or []) if isinstance(packet, dict) else []
    if not isinstance(declared, list):
        # A scalar here would be iterated per character, producing a message opening of one character
        # per line with the slash command destroyed — success-shaped and silent.
        raise ValueError("methodology_invocation is one invocation line per skill, as a list")
    lines = [str(line).strip() for line in declared if str(line).strip()]
    opening = "\n".join(lines) + "\n\n" if lines else ""
    return (
        f"{opening}"
        "Execute the assigned DAST job and return the required structured result.\n\n"
        f"AGENT_INPUT:\n{agent_input}\n"
    )


def resume_job_launch_command(command: list[str], session: str = "") -> list[str]:
    """The same argv, continuing the session it opened, or the named earlier one, rather than opening another.

    Every other element is carried unchanged on purpose: the session's cached prompt prefix is keyed on
    the system prompt these flags produce, and a correction that rewrites that prefix costs what a fresh
    attempt costs. Measured on this CLI — identical flags read the prefix from cache, an added flag
    rewrote it whole.
    """
    resumed = list(command)
    if RESUME_FLAG in resumed:
        # Already continuing its session, so this is the answer. Idempotent because two callers ask for
        # it independently and one can follow the other: a handout that continues a session is launched
        # through here, and a refused result from that same turn is repaired through here again.
        index = resumed.index(RESUME_FLAG)
    elif SESSION_FLAG in resumed:
        index = resumed.index(SESSION_FLAG)
        resumed[index] = RESUME_FLAG
    else:
        raise ValueError("only a launch carrying --session-id can be resumed")
    if session:
        resumed[index + 1] = session
    return resumed


RESULT_REPAIR = (
    "Do not revisit your conclusions and send nothing to the target. Run a command only where a refusal names it. "
    "Return the same result through StructuredOutput with only the refused parts corrected. Leave a refused part out "
    "only if it is not true; otherwise correct it."
)


#: The same for an answer whose skill bodies the session drafted as files.
DRAFT_REPAIR = (
    "Do not revisit your conclusions. Where a refusal is about a skill's body, edit those lines in its draft and "
    "leave the rest of the file as it stands; correct anything else in the result. Then return the result through "
    "StructuredOutput again."
)


#: The same for an answer whose candidates are files in the session's staging directory.
CANDIDATE_REPAIR = (
    "Do not revisit your conclusions. Where a refusal is about a candidate's content, correct that file in "
    "`$DAST_REPAIR_STAGING`; correct anything else in the result. Then return the result through "
    "StructuredOutput again."
)


def build_correction_input(refusals, *, repair: str = RESULT_REPAIR) -> str:
    """The sole message a resumed session is given: repair the result, do not repeat the work.

    Without the second sentence the session re-reads its assignment and probes the target again, which is
    the cost this path exists to avoid. `repair` says where the refused parts are corrected; by default
    the result itself holds them.
    """
    listed = [str(value).strip() for value in refusals if str(value).strip()]
    if not listed:
        raise ValueError("a correction needs the refusal it is repairing")
    return (
        "Your structured result was refused:\n"
        + "\n".join(f"- {value}" for value in listed)
        + "\n\nThe work is accepted and no new work is required. " + repair + "\n"
    )


def build_wait_settlement_input(ended) -> str:
    """The sole message a resumed session is given after the host ended its wait: settle without waiting again."""
    return (
        "\n".join(str(value) for value in ended)
        + "\n\nRead what your stopped background work already wrote to the job's working directory, and settle from it "
        "and the evidence you hold. Send nothing more to the target, start no new measurement and declare no further "
        "wait. Return the final result through StructuredOutput, recording what stayed unmeasured as unsettled.\n"
    )


def build_continuation_input(agent_input: str, assignment_file: str) -> str:
    """The sole message a session is given when its job is handed out again to it.

    Distinct from `build_correction_input`, which repairs a refused RESULT and forbids new work. One message
    serves every reason a session is continued: the packet states it, and more than one can apply.

    A session told everything new by that reason is not sent the assignment it already holds; `assignment_file` is
    where the packet of this handout is kept, for one that compacted it away. Every other packet is carried whole.
    Its skill invocations are not repeated as the message's opening: the session expanded them when it was opened,
    and a second expansion would hand it the whole methodology again.
    """
    if not str(agent_input or "").strip():
        raise ValueError("a continuation needs the assignment it is continuing")
    packet = json.loads(agent_input)
    opening = (
        "This session already holds your earlier work on this assignment and the methodology it was opened "
        "with. Continue from there: do not start over, and do not repeat work whose result you already hold. "
        "Processes you left running in the session and files under `/tmp` are gone.\n\n"
    )
    asked_again = AskedAgain.model_validate(packet["prepared_context"].get("asked_again") or {})
    if asked_again.is_all_that_is_new:
        return (
            f"{opening}"
            f"You are asked again because of this (`prepared_context.asked_again`):\n{asked_again.reason}\n\n"
            "Nothing else in your assignment changed. Only if you can no longer recall it, read it in "
            f"{assignment_file}.\n\n"
            f"Then answer again through StructuredOutput, for attempt {packet['identity']['attempt']}.\n"
        )
    return (
        f"{opening}"
        "AGENT_INPUT below is the assignment as it stands now and replaces the earlier copy. It states why "
        "you are asked again:\n"
        "- `prepared_context.recovery`: the previous attempt did not settle the job. Resolve every refusal it "
        "lists. A command that was cut off may still have taken effect, so check the state it left before "
        "repeating any write.\n"
        "- an `operations` row of the attempt before this one: the command you handed to the host has finished, "
        "and its outcome is recorded there.\n"
        "- `prepared_context.asked_again`: what happened since this job last ended. Work from it and from the "
        "material this packet holds now.\n\n"
        "Then answer again through StructuredOutput, for the attempt this AGENT_INPUT names.\n\n"
        f"AGENT_INPUT:\n{agent_input}\n"
    )


def build_integration_launch_command(run_id: str, *, scan_cli: str) -> list[str]:
    """Build argv for an autonomous run; its prompt is supplied over stdin."""
    return [scan_cli, "-p", SESSION_FLAG, session_id(run_id), *LAUNCH_FLAGS]
