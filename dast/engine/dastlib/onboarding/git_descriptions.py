"""Optional Git persistence; a successful push is required before runtime activation."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from dastlib.domain.git_ref import valid_git_ref
from dastlib.domain.onboarding_models import OnboardingTask
from dastlib.registry.target_bundles import TargetBundleStore, read_bundle


@dataclass(frozen=True)
class GitDescriptions:
    """Administrator-configured remote; operator prompts cannot select its repository or branch."""

    remote: str
    branch: str
    author_name: str
    author_email: str
    workspace: Path
    timeout_seconds: float = 120

    def __post_init__(self):
        if not self.remote or self.remote.startswith("-") or not valid_git_ref(self.branch):
            raise ValueError("description Git remote and branch must be configured")
        if not self.author_name or not self.author_email or self.timeout_seconds <= 0:
            raise ValueError("description Git identity and command timeout must be configured")

    def _git(self, directory, *arguments):
        environment = {
            **os.environ,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_AUTHOR_NAME": self.author_name,
            "GIT_AUTHOR_EMAIL": self.author_email,
            "GIT_COMMITTER_NAME": self.author_name,
            "GIT_COMMITTER_EMAIL": self.author_email,
        }
        try:
            result = subprocess.run(
                ["git", "-C", str(directory), "-c", "core.hooksPath=/dev/null", *arguments],
                check=True,
                capture_output=True,
                text=True,
                env=environment,
                timeout=self.timeout_seconds,
            )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            # Transport diagnostics may echo credential-bearing remote URLs.
            raise OSError(f"description Git operation {arguments[0]!r} failed") from error
        return result.stdout.strip()

    def save(self, task: OnboardingTask, bundles: TargetBundleStore) -> str:
        self.workspace.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="publication-", dir=self.workspace) as temporary:
            checkout = Path(temporary)
            self._git(checkout, "init", "--initial-branch", self.branch)
            self._git(checkout, "remote", "add", "origin", self.remote)
            # Empty repositories have no branch yet. Any transport error still fails this operation.
            heads = self._git(checkout, "ls-remote", "--heads", "origin", f"refs/heads/{self.branch}")
            if heads:
                self._git(checkout, "fetch", "--no-tags", "origin", f"refs/heads/{self.branch}")
                self._git(checkout, "checkout", "-B", self.branch, "FETCH_HEAD")
            for target in task.proposal.targets:
                source = bundles.revisions / target.target / target.revision
                manifest = read_bundle(source, expected_revision=target.revision)
                destination = checkout / "target-revisions" / target.target / target.revision
                # Never follow repository-controlled symlinks while copying publication data.
                for component in (checkout / "target-revisions", destination.parent, destination):
                    if component.is_symlink():
                        raise ValueError("description Git repository contains a symlink in the publication path")
                if destination.exists():
                    if read_bundle(destination, expected_revision=target.revision) != manifest:
                        raise ValueError("description Git revision differs from the approved bundle")
                else:
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copytree(source, destination, symlinks=True)
                    read_bundle(destination, expected_revision=target.revision)
            self._git(checkout, "add", "--", "target-revisions")
            if self._git(checkout, "diff", "--cached", "--name-only"):
                self._git(checkout, "commit", "-m", f"Save approved target descriptions {task.approved_digest}")
            commit = self._git(checkout, "rev-parse", "HEAD")
            self._git(checkout, "push", "origin", f"HEAD:refs/heads/{self.branch}")
            return f"git:{commit}"
