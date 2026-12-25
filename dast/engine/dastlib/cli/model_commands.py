"""Check the runner's configured model connection, and accept a model backend before it serves sessions."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from dastlib import model_acceptance, model_acceptance_probes
from dastlib.claude_backend import prepare_connection, selected_backend
from dastlib.onboarding.research_session import ResearchSessionSettings
from dastlib.scan_launch import AGENT_EXECUTION_PROMPT, resolve_scan_cli
from dastlib.secret_scrub import project_redactor


def configure_model_check(parser):
    parser.add_argument("--scan-cli", default="", help="absolute path to the installed Claude CLI")
    parser.add_argument("--onboarding", action="store_true",
                        help="check onboarding readiness using the shared host authentication policy")
    parser.add_argument("--acceptance", action="store_true",
                        help="probe the selected backend through the real CLI and record whether it may serve sessions")


def run_model_check(args, runtime):
    redact = project_redactor(runtime.layout.project_root, runtime.layout.database_path)
    if args.acceptance:
        return _run_acceptance(args, runtime, redact)
    try:
        executable = resolve_scan_cli(args.scan_cli)
        with tempfile.TemporaryDirectory(prefix="dast-model-check-") as temporary, prepare_connection(
            runtime.settings.org, state_directory=Path(temporary), inherited=os.environ,
            redactor=redact, acceptance_directory=Path(runtime.layout.history_dir),
        ) as connection:
            if not connection.environment.get("ANTHROPIC_BASE_URL"):
                status = subprocess.run(
                    [executable, *connection.arguments, "auth", "status", "--json"],
                    env=connection.environment, capture_output=True, check=False,
                )
                if status.returncode:
                    raise ValueError(
                        "Claude authentication is unavailable for this runner; "
                        "configure a dedicated auth_directory, explicit model authentication, "
                        "or a compatible backend"
                    )
        if args.onboarding:
            _warn_unless_onboarding_is_accepted(runtime, redact)
    except (OSError, ValueError, RuntimeError) as error:
        print(redact(f"model-check: {error}"), file=sys.stderr)
        return 1
    print(json.dumps({"configuration_valid": True}))
    return 0


def _warn_unless_onboarding_is_accepted(runtime, redact):
    """Scans may start on this backend, so onboarding alone does not make the check fail."""
    try:
        model_acceptance.require_accepted(
            Path(runtime.layout.history_dir), *selected_backend(runtime.settings.org, os.environ), os.environ,
            live_input=True)
    except ValueError as error:
        print(redact(f"model-check: onboarding is not ready: {error}"), file=sys.stderr)


def _run_acceptance(args, runtime, redact):
    """Probe, keep the record where sessions look for it, and answer whether the backend was accepted."""
    try:
        executable = resolve_scan_cli(args.scan_cli)
        with tempfile.TemporaryDirectory(prefix="dast-model-acceptance-") as temporary:
            record = model_acceptance_probes.run_acceptance(
                runtime.settings.org, scan_cli=executable, project_root=Path(runtime.layout.project_root),
                prompt_file=Path(runtime.layout.project_root) / AGENT_EXECUTION_PROMPT,
                root=Path(temporary), inherited=os.environ, redactor=redact,
                # The same boundary binary research sessions run in.
                bwrap=ResearchSessionSettings.model_validate(runtime.settings.org.get("onboarding_worker") or {}).bwrap,
            )
        path = model_acceptance.write_record(Path(runtime.layout.history_dir), record)
    except (OSError, ValueError, RuntimeError) as error:
        print(redact(f"model-check: {error}"), file=sys.stderr)
        return 1
    print(json.dumps({
        **record.model_dump(mode="json"), "accepted": not record.unmet(live_input=False),
        "accepted_for_onboarding": not record.unmet(live_input=True), "record": str(path),
    }, indent=2))
    return 1 if record.unmet(live_input=True) else 0
