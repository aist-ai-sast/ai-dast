"""A checkout that holds an instance's targets and tracks a remote, as git publication needs it."""

import subprocess


def git(directory, *arguments) -> str:
    return subprocess.run(["git", "-C", str(directory), *arguments], check=True, capture_output=True,
                          text=True).stdout.strip()


def push_all(checkout, message) -> None:
    git(checkout, "add", ".")
    git(checkout, "commit", "--allow-empty", "-m", message)
    git(checkout, "push", "-u", "origin", "main")


def track(checkout, remote) -> None:
    """Make `checkout` a repository on `main` whose content is committed and pushed to a new `remote`."""
    git(checkout, "init", "--bare", "--initial-branch", "main", str(remote))
    git(checkout, "init", "--initial-branch", "main")
    git(checkout, "config", "user.name", "Operator")
    git(checkout, "config", "user.email", "operator@example.test")
    git(checkout, "remote", "add", "origin", str(remote))
    push_all(checkout, "Existing targets")
