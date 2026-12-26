"""Prove this host draws the engine's session boundary where its runs work, and keeps prepared services behind it.

Run by the deployment as the scan runner, with the engine's location variables and the directory it made for the
services' sockets. A host that refuses would otherwise fail every run. Exits non-zero with one sentence naming what
is missing.
"""

import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.environ["DAST_PROJ"], "dast", "engine"))

from dastlib import layout  # noqa: E402
from dastlib.run import prepared_services, session_sandbox  # noqa: E402

RUN_ID = "deployment-check"
#: Longer than the launcher accepts unless the host raised its limits; an agent's command carries as much.
LONG_ARGUMENT = "a" * 100_000


def verify(project, workspace, socket_root):
    if not layout.services_sockets_dir().startswith(socket_root + os.sep):
        return f"the engine does not keep its services' sockets in {socket_root}, which this deployment made for them"
    hidden = os.path.join(workspace, "hidden")
    os.makedirs(hidden)
    boundary = session_sandbox.SessionBoundary(project, (hidden,))
    long = session_sandbox.build(["true", LONG_ARGUMENT], boundary).command
    if subprocess.run(long, capture_output=True, timeout=60, check=False).returncode:
        return "the session launcher refuses a command as long as an agent's; raise its limits in firejail.config"
    socket = prepared_services.reach(workspace, RUN_ID, boundary, starts=True, environment=dict(os.environ))
    try:
        sandbox = session_sandbox.build(
            ["sh", "-c", 'ls "$0/hidden" 2>/dev/null && exit 3; touch "$0/evidence" || exit 4; '
                         f'tmux -N -S "${session_sandbox.SERVICES_SOCKET_ENV}" new-session -d true', workspace],
            boundary, used_paths=(workspace,), services_socket=socket)
        session = subprocess.run(sandbox.command, capture_output=True, text=True, timeout=60, check=False)
    finally:
        ended = prepared_services.end(workspace, RUN_ID)
    if ended is not prepared_services.ServicesState.ENDED:
        return f"the server that keeps a run's services could not be ended ({ended})"
    if session.returncode == 3:
        return "a session reads a directory its boundary hides"
    if session.returncode == 4:
        return f"a session cannot write its run's evidence under {os.path.dirname(workspace)}"
    if session.returncode:
        return f"a session cannot use its run's services (exit {session.returncode}): {session.stderr.strip()[-400:]}"
    return ""


try:
    installed = layout.resolve_project_layout()
    with tempfile.TemporaryDirectory(prefix=".dast-boundary-", dir=installed.history_dir) as directory:
        problem = verify(installed.project_root, directory, sys.argv[1])
except (OSError, subprocess.TimeoutExpired, session_sandbox.SandboxUnavailable) as error:
    problem = str(error)
if problem:
    sys.exit(problem)
