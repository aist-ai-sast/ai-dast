"""One git command run where no person is there to answer it."""

from __future__ import annotations

import os
import subprocess

from dastlib import kernel as kernel_mod


def run(directory, *arguments, env=None, stdin=None, timeout=kernel_mod.HANG_BACKSTOP_SECONDS,
        ) -> subprocess.CompletedProcess[str]:
    """Run git in `directory` with no hook, no prompt and a time limit; the caller reads the exit status.

    `OSError` and `subprocess.TimeoutExpired` say git gave no answer. What git wrote can name the remote, so a
    caller whose remote may carry a credential keeps that text out of its own errors.
    """
    source = {"stdin": subprocess.DEVNULL} if stdin is None else {"input": stdin}
    return subprocess.run(
        ["git", "-C", str(directory), "-c", "core.hooksPath=/dev/null", *arguments],
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0", **(env or {})}, capture_output=True, encoding="utf-8",
        timeout=timeout, check=False, **source)
