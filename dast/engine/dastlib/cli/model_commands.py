"""Check the runner's configured model connection without starting a research session."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from dastlib.claude_backend import prepare_connection
from dastlib.scan_launch import resolve_scan_cli
from dastlib.secret_scrub import project_redactor


def configure_model_check(parser):
    parser.add_argument("--scan-cli", default="", help="absolute path to the installed Claude CLI")
    parser.add_argument("--onboarding", action="store_true",
                        help="check authentication available to isolated onboarding research")


def run_model_check(args, runtime):
    redact = project_redactor(runtime.layout.project_root, runtime.layout.database_path)
    try:
        executable = resolve_scan_cli(args.scan_cli)
        with tempfile.TemporaryDirectory(prefix="dast-model-check-") as temporary, prepare_connection(
            runtime.settings.org, state_directory=Path(temporary), inherited=os.environ,
            confined=args.onboarding, redactor=redact,
        ) as connection:
            if not connection.environment.get("ANTHROPIC_BASE_URL"):
                environment = dict(connection.environment)
                if args.onboarding:
                    environment["HOME"] = temporary
                status = subprocess.run(
                    [executable, *connection.arguments, "auth", "status", "--json"],
                    env=environment, capture_output=True, check=False,
                )
                if status.returncode:
                    raise ValueError(
                        "Claude authentication is unavailable for this runner; "
                        "configure a dedicated auth_directory, explicit model authentication, "
                        "or a compatible backend for isolated research"
                    )
    except (OSError, ValueError, RuntimeError) as error:
        print(redact(f"model-check: {error}"), file=sys.stderr)
        return 1
    print(json.dumps({"configuration_valid": True}))
    return 0
