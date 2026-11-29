"""
The scan launch contract.

These assertions moved here from the run supervisor when scan execution left the gateway
container. The command and its tool allowlist are now decided on the host side, by the component
that already holds the credentials — so this is where they are pinned.
"""


import json
import uuid

from dastlib import scan_launch


def test_allowed_tools_includes_task_so_the_orchestrator_can_spawn_subagents():
    # Regression guard: without "Task" the headless session cannot spawn dast-check-runner/
    # dast-discovery/dast-verify/dast-change-analyst/dast-report-writer/dast-runbook at all —
    # every wave in monthly-dast.md's Phase 6 would silently do nothing.
    assert "Task" in scan_launch.ALLOWED_TOOLS


def test_the_session_can_wait_for_a_step_that_outlives_one_command():
    """The perimeter external view takes longer than a command timeout. Without a way to be woken
    when it finishes, the session polls by hand and then narrates — and a narration turn ends a
    headless session, which is how a run reported success from Phase 2."""
    assert "Monitor" in scan_launch.ALLOWED_TOOLS


def test_the_launched_session_has_no_atlassian_connector_surface():
    """Jira and Confluence input collection is mechanical and needs no tenant-wide MCP reader."""
    command = scan_launch.build_integration_launch_command("d" * 32, scan_cli="/opt/scan-cli/claude")
    allowed = set(command[command.index("--allowedTools") + 1].split(","))

    # Compared as an exact set, not searched for write-shaped names: a denylist by name admits
    # `updateConfluencePage`, `editJiraIssue` and `transitionJiraIssue` while reading as if it forbade
    # them. Adding any connector tool, read or write, has to change this line.
    assert {tool for tool in allowed if tool.startswith("mcp__")} == set()


def test_integration_launch_command_uses_verified_flags():
    command = scan_launch.build_integration_launch_command("a" * 32, scan_cli="/opt/scan-cli/claude")

    # argv[0] is the RESOLVED CLI path the caller passed, never a bare name: systemd resolves no
    # PATH, so a bare name fails FileNotFoundError once per admitted run.
    assert command[:2] == ["/opt/scan-cli/claude", "-p"]
    # Something on argv must name the run: `_process_is_the_session_for` reads it back out of `/proc` to
    # tell this session from a stranger that inherited its pid, and that decision arms a signal.
    assert command[command.index("--session-id") + 1] == str(uuid.UUID("a" * 32))
    assert "--output-format" in command
    assert "stream-json" in command
    # The input channel stays open for the life of the run. A session whose input has ended terminates
    # still-running background work and exits — which for a scan means losing a wave mid-probe.
    assert command[command.index("--input-format") + 1] == "stream-json"
    # verified against the real installed CLI: stream-json + --print requires --verbose
    assert "--verbose" in command
    allowed = command[command.index("--allowedTools") + 1].split(",")
    assert set(allowed) == set(scan_launch.ALLOWED_TOOLS)
    # The launch grants by naming. A mode that auto-approves whatever is not named would have to
    # enumerate every MCP server that might attach, and a server nobody enumerated comes with its
    # writes — so the boundary stays the one that fails closed.
    assert "bypassPermissions" not in command


def test_the_tool_allowlist_is_not_environment_overridable(monkeypatch):
    """
    The allowlist is a security boundary, not tuning. Anything with shell access to the box
    could otherwise widen the autonomous session's permissions and defeat the point of it.
    """
    monkeypatch.setenv("ALLOWED_TOOLS", "Bash,Write,WebFetch,Everything")
    monkeypatch.setenv("DAST_ALLOWED_TOOLS", "Bash,Write,WebFetch,Everything")

    command = scan_launch.build_integration_launch_command("b" * 32, scan_cli="/opt/scan-cli/claude")

    assert set(command[command.index("--allowedTools") + 1].split(",")) == set(scan_launch.ALLOWED_TOOLS)


def test_a_named_job_gets_one_inline_packet_without_the_old_generic_launcher():
    run_id = "c" * 32
    schema = {"type": "object", "required": ["outcome"]}
    command = scan_launch.build_job_launch_command(
        run_id, "phase-3-check", 1, scan_cli="/opt/scan-cli/claude",
        agent_profile="dast-check-runner", result_schema=schema)
    packet = json.dumps({"schema_version": 1, "identity": {"job_id": "phase-3-check"}})
    instruction = scan_launch.build_job_input(packet)

    assert not [item for item in command if "dast-job" in item]
    assert command.count("-p") == 1
    assert command[command.index("--agent") + 1] == "dast-check-runner"
    # Live: the runner publishes each event as the session produces it, and the CLI refuses this
    # format under `-p` without `--verbose`.
    assert command[command.index("--output-format") + 1] == "stream-json"
    assert "--verbose" in command
    assert json.loads(command[command.index("--json-schema") + 1]) == schema
    assert "--input-format" not in command
    assert command[command.index("--allowedTools") + 1].split(",") == scan_launch.ALLOWED_TOOLS
    assert "bypassPermissions" not in command
    assert packet in instruction and instruction.endswith("\n")


