"""Published targets committed and pushed in the repository that holds the instance's targets."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class GitDescriptions:
    """The host's own git CLI: the checkout's branch, upstream, identity and credentials."""

    timeout_seconds: float = 120

    def _git(self, directory, *arguments):
        environment = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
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

    def _repository(self, directory: Path) -> tuple[Path, str]:
        root = Path(self._git(directory.parent, "rev-parse", "--show-toplevel"))
        return root, directory.absolute().relative_to(root).as_posix()

    def admit(self, directory: Path, *, approved_in_place: bool) -> None:
        """Refuse to publish over uncommitted changes the approved version was not made from."""
        root, relative = self._repository(directory)
        if self._git(root, "status", "--porcelain", "--untracked-files=all", "--", relative) and not approved_in_place:
            raise ValueError(f"{relative} has uncommitted changes; commit or discard them before publishing")

    def save(self, directory: Path, *, approval: str) -> str:
        """Commit only `directory` and push it to the checked-out branch's upstream, carrying nothing else.

        A state only the operator can settle — no upstream, the remote ahead, unpushed work of their own,
        a commit their git configuration refuses — is a ValueError; a transport fault stays retryable.
        """
        root, relative = self._repository(directory)
        try:
            branch = self._git(root, "symbolic-ref", "--short", "HEAD")
            remote = self._git(root, "config", f"branch.{branch}.remote")
            merge = self._git(root, "config", f"branch.{branch}.merge")
        except OSError as error:
            raise ValueError("the targets checkout needs a branch with an upstream to publish") from error
        self._git(root, "fetch", "--no-tags", remote, merge)
        upstream = self._git(root, "rev-parse", "FETCH_HEAD")
        if self._git(root, "rev-list", f"HEAD..{upstream}"):
            raise ValueError(f"{branch} is behind its upstream; pull before publishing")
        unpushed = f"{upstream}..HEAD"
        catalog = Path(relative).parent.as_posix()
        if self._git(root, "log", "--format=", "--name-only", unpushed, "--", ".", f":!{catalog}"):
            raise ValueError(f"{branch} has unpushed commits of its own; push them before publishing")
        # This path's own interrupted commit is pushed below; another target's waits for its own publication.
        if self._git(root, "log", "--format=", "--name-only", unpushed, "--", catalog, f":!{relative}"):
            raise OSError(f"{branch} holds another target's unpushed publication; retrying after it is pushed")
        self._git(root, "add", "--all", "--", relative)
        if self._git(root, "diff", "--cached", "--name-only", "--", relative):
            try:
                self._git(root, "commit", "--only", "-m", f"Publish target {directory.name} {approval}",
                          "--", relative)
            except OSError as error:
                raise ValueError("git refused the publication commit; check its identity and signing") from error
        commit = self._git(root, "rev-parse", "HEAD")
        self._git(root, "push", remote, f"HEAD:{merge}")
        return f"git:{commit}"
