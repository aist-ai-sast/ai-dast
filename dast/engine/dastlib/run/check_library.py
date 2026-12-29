"""The library of checks every instance shares: the version each works from, and where its growth is published.

The library is the Git repository the check namespace is a checkout of. One branch is what a person accepted; the
growth branch is that one with every audited change on top, open to the person as one pull request. What an
instance publishes is written as commits, never through the checkout a session may be reading, so the checkout
moves in one place only: `CheckLibrary.adopt`, which the runner calls between runs, while no session is live.
"""

from __future__ import annotations

import dataclasses
import os
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path

from dastlib import git_command, org_config as org_config_mod
from dastlib.credentials_store import CredentialsUnavailable, stored_secret
from dastlib.org_config import LibrarySettings
from dastlib.run import snapshot_sources as snapshot_sources_mod
from dastlib.workflow import check_namespace as check_namespace_mod

#: One bound for every call: none of them waits for a person, and a remote that never answers must not hold a runner.
ANSWER_SECONDS = 120
#: How many times a publication is tried, each from the library's latest version.
PUSH_ATTEMPTS = 3
#: The version the checkout was last moved to, which it may be moved from although the library has dropped it.
_ADOPTED = "refs/dast/adopted"
#: Git's own way to be given a credential outside its arguments and configuration; the empty one drops the account's.
_GIT_CREDENTIAL = ("-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential")
_REVIEW_TITLE = "Checks taught by confirmed findings"
_REVIEW_BODY = "Every change here was written from a confirmed finding and accepted by an independent audit."


class LibraryUnavailable(RuntimeError):
    """The library could not be read or written now; what was to be published is kept by its caller."""


class CheckGone(LibraryUnavailable):
    """The library no longer holds the check a caller works on."""


@dataclasses.dataclass(frozen=True)
class Head:
    """The library's latest version, the accepted branch included."""

    #: The commits the next publication continues. Two where the accepted branch has moved on and merges cleanly.
    parents: tuple[str, ...]
    tree: str
    #: Files the accepted and growth branches both changed in ways Git cannot combine, and the merge they stand in:
    #: there each holds both versions, marked where they differ.
    conflicts: frozenset[str] = frozenset()
    merge: Head | None = None


@dataclasses.dataclass(frozen=True)
class Published:
    commit: str


@dataclasses.dataclass(frozen=True)
class Moved:
    """Nothing was published: these files changed since the bodies were written."""

    #: Each body combined with what overtook it.
    bodies: Mapping[str, Revision]
    #: The library's version of each, which the combined body replaces.
    latest: Mapping[str, Revision]


@dataclasses.dataclass(frozen=True)
class Revision:
    """One file's text, and the version it replaces by its object id in the library."""

    text: str
    base: str
    #: Git could not combine two versions, so the text holds both where they differ.
    conflicted: bool = False


@dataclasses.dataclass(frozen=True)
class Adoption:
    """The version `adopt` left the checkout on, and why it stayed there when it was held."""

    commit: str
    changed: bool = False
    held: str = ""


class CheckLibrary:
    """One instance's checkout of the library, and the remote it shares with the others."""

    def __init__(self, checkout: str, settings: LibrarySettings, creds_path: str):
        self.checkout = os.path.realpath(checkout)
        self.settings = settings
        self._creds_path = creds_path
        self._accepted, self._growth = settings.accepted_branch, settings.growth_branch

    # ── reading ───────────────────────────────────────────────────────────────────────────────

    def head(self) -> Head:
        """Read the remote and return its latest version."""
        self._git("fetch", "--prune", "--quiet", "origin", "+refs/heads/*:refs/remotes/origin/*", remote=True)
        main = self._commit(self._accepted)
        if not main:
            raise LibraryUnavailable(f"the check library has no {self._accepted!r} branch")
        growth = self._commit(self._growth)
        if not growth or self._contains(main, growth):
            return Head((main,), self._tree(main))
        if self._contains(growth, main):
            return Head((growth,), self._tree(growth))
        # By name, because the names label the marks in a conflict: a commit id there would change its text each time.
        status, merged = self._answer("merge-tree", "--write-tree", "--name-only", "--no-messages", "-z",
                                      f"origin/{self._growth}", f"origin/{self._accepted}")
        if status > 1:
            raise LibraryUnavailable("the check library's branches could not be compared")
        tree, *files = [row for row in merged.split("\0") if row]
        merge = Head((growth, main), tree)
        return merge if status == 0 else Head((growth,), self._tree(growth), frozenset(files), merge)

    def revision(self, head: Head, path: str) -> Revision:
        """One file as a new text of it must start: its latest version, or both versions where they conflict."""
        tree = head.merge.tree if path in head.conflicts else head.tree
        status, blob = self._answer("rev-parse", "--verify", "--quiet", f"{tree}:{path}")
        if status:
            raise CheckGone(f"the check library no longer holds {path}")
        return Revision(self._git("cat-file", "blob", blob.strip()), blob.strip(), path in head.conflicts)

    # ── publishing ────────────────────────────────────────────────────────────────────────────

    def publish(self, bodies: Mapping[str, Revision], message: str) -> Published | Moved:
        """Add these texts to the growth branch as one commit, or answer what has changed under them.

        The answers to conflicts between the branches are published together and alone, because the commit holding
        them is the merge.
        """
        for _attempt in range(PUSH_ATTEMPTS):
            head = self.head()
            overtaken = {path: latest for path, body in bodies.items()
                         if (latest := self.revision(head, path)).base != body.base and latest.text != body.text}
            if overtaken:
                return Moved({path: self._combined(bodies[path], latest) for path, latest in overtaken.items()},
                             overtaken)
            answers = head.conflicts & set(bodies)
            if answers and set(bodies) != head.conflicts:
                raise LibraryUnavailable(f"these conflicts are answered together: {', '.join(sorted(head.conflicts))}")
            commit = self._commit_of(head.merge if answers else head, bodies, message)
            if commit == self._commit(self._growth) or self._pushed(commit):
                return Published(commit)
        raise LibraryUnavailable(f"other instances published {PUSH_ATTEMPTS} times while this one was publishing")

    def request_review(self) -> None:
        """Open the one pull request that offers the growth branch to a person, where it is not open already.

        A growth branch that holds nothing beyond the accepted one offers nothing: GitHub refuses that request.
        """
        if self._tree(self._commit(self._growth)) == self._tree(self._commit(self._accepted)):
            return
        listed = self._github("pr", "list", "--head", self._growth, "--state", "open", "--json", "number",
                              "--jq", "length")
        if listed.strip() == "0":
            self._github("pr", "create", "--base", self._accepted, "--head", self._growth, "--title", _REVIEW_TITLE,
                         "--body", _REVIEW_BODY)

    def rehearse(self) -> None:
        """Prove this instance can read the library and publish to it, changing nothing there."""
        parent = self.head().parents[0]
        self._git("push", "--dry-run", "--quiet", "origin", f"{parent}:refs/heads/{self._growth}", remote=True)
        self._github("pr", "list", "--head", self._growth, "--state", "open")

    # ── the checkout ──────────────────────────────────────────────────────────────────────────

    def adopt(self, validate: Callable[[str], str]) -> Adoption:
        """Move the checkout to the library's latest version, unless `validate` names what is wrong with it.

        `validate` is given a project root whose check namespace is the candidate. The caller sees to it
        that no session reads the checkout meanwhile.
        """
        current = self._git("rev-parse", "HEAD").strip()
        if self._git("status", "--porcelain").strip():
            return Adoption(current, held="the check library's checkout carries edits of its own")
        head = self.head()
        if len(head.parents) == 2:
            published = self.publish({}, f"Bring {self._accepted} into {self._growth}")
            candidate = published.commit
        else:
            candidate = head.parents[0]
        if candidate == current:
            return Adoption(current)
        adopted = self._answer("rev-parse", "--verify", "--quiet", _ADOPTED)[1].strip()
        if current != adopted and not self._contains(candidate, current):
            return Adoption(current, held="the check library's checkout holds commits the library does not")
        refused = self._validated(candidate, validate)
        if refused:
            return Adoption(current, held=f"version {candidate[:12]} does not fit this engine: {refused}")
        landed = snapshot_sources_mod.checkout_and_verify(self.checkout, candidate)
        if landed.error:
            raise LibraryUnavailable(landed.error)
        self._git("update-ref", _ADOPTED, candidate)
        return Adoption(candidate, changed=True)

    def _validated(self, commit: str, validate) -> str:
        with tempfile.TemporaryDirectory(prefix="dast-checks-", ignore_cleanup_errors=True) as directory:
            checks = check_namespace_mod.checks_dir(directory)
            try:
                self._git("worktree", "add", "--quiet", "--detach", checks, commit)
                return validate(directory)
            finally:
                self._answer("worktree", "remove", "--force", checks)

    # ── commits ───────────────────────────────────────────────────────────────────────────────

    def _commit_of(self, head: Head, bodies, message: str) -> str:
        """The commit holding these texts on `head`; `head`'s own commit when they change nothing."""
        with tempfile.TemporaryDirectory() as scratch:
            index = {"GIT_INDEX_FILE": os.path.join(scratch, "index")}
            self._git("read-tree", head.tree, env=index)
            for path, body in bodies.items():
                mode = self._git("ls-tree", "--format=%(objectmode)", head.tree, "--", path).strip()
                blob = self._git("hash-object", "-w", "--stdin", stdin=body.text).strip()
                self._git("update-index", "--cacheinfo", f"{mode},{blob},{path}", env=index)
            tree = self._git("write-tree", env=index).strip()
        if len(head.parents) == 1 and tree == self._tree(head.parents[0]):
            return head.parents[0]
        parents = [argument for parent in head.parents for argument in ("-p", parent)]
        return self._git("commit-tree", tree, *parents, "-m", message).strip()

    def _pushed(self, commit: str) -> bool:
        """Whether the growth branch now is `commit`; false when another instance published first."""
        status, answer = self._answer("push", "--porcelain", "origin", f"{commit}:refs/heads/{self._growth}",
                                      remote=True)
        if status == 0:
            return True
        refusals = [line for line in answer.splitlines() if line.startswith("!")]
        # `[rejected]` is git's own word for a branch that moved on; the server's refusal is `[remote rejected]`.
        if refusals and all("[rejected]" in line for line in refusals):
            return False
        raise LibraryUnavailable(
            "the check library did not take the publication: " + ("; ".join(refusals) or answer.strip())[-300:])

    def _combined(self, body: Revision, latest: Revision) -> Revision:
        """`body` carried over to the file's latest version, marking what both changed."""
        with tempfile.TemporaryDirectory() as scratch:
            files = {name: os.path.join(scratch, name) for name in ("proposed", "base", "latest")}
            versions = {"proposed": body.text, "base": self._git("cat-file", "blob", body.base), "latest": latest.text}
            for name, text in versions.items():
                Path(files[name]).write_text(text, encoding="utf-8")
            status, merged = self._answer(
                "merge-file", "-p", "-L", "proposed", "-L", "base", "-L", "latest", *files.values())
        if status > 127 or status < 0:
            raise LibraryUnavailable("two versions of a check could not be combined")
        # The latest version may itself hold two texts Git could not combine.
        return Revision(merged, latest.base, status > 0 or latest.conflicted)

    # ── git ───────────────────────────────────────────────────────────────────────────────────

    def _commit(self, branch: str) -> str:
        return self._answer("rev-parse", "--verify", "--quiet", f"refs/remotes/origin/{branch}")[1].strip()

    def _tree(self, commit: str) -> str:
        return self._git("rev-parse", f"{commit}^{{tree}}").strip()

    def _contains(self, commit: str, ancestor: str) -> bool:
        return self._answer("merge-base", "--is-ancestor", ancestor, commit)[0] == 0

    def _git(self, *arguments, **options) -> str:
        status, output = self._answer(*arguments, **options)
        if status:
            raise LibraryUnavailable(f"git {arguments[0]} failed in the check library: {output.strip()[-300:]}")
        return output

    def _answer(self, *arguments, remote=False, env=None, stdin=None) -> tuple[int, str]:
        """One git command's exit status and what it wrote, for a caller to whom a non-zero status is an answer."""
        given = self._credential() if remote else {}
        try:
            result = git_command.run(
                self.checkout, *(_GIT_CREDENTIAL if remote else ()), *arguments,
                env={**self._author(), **given, **(env or {})}, stdin=stdin, timeout=ANSWER_SECONDS)
        except (OSError, subprocess.TimeoutExpired, UnicodeDecodeError) as error:
            raise _no_answer("git", error) from error
        return result.returncode, result.stdout or result.stderr

    def _author(self) -> dict[str, str]:
        name, email = self.settings.author_name, self.settings.author_email
        return {"GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": email, "GIT_COMMITTER_NAME": name,
                "GIT_COMMITTER_EMAIL": email}

    def _credential(self) -> dict[str, str]:
        """The credential for one command, in the variable `gh` itself reads; none where its own login serves."""
        if not self.settings.credential_ref:
            return {}
        try:
            return {"GH_TOKEN": stored_secret(self.settings.credential_ref, self._creds_path)}
        except CredentialsUnavailable as error:
            raise LibraryUnavailable(f"the check library's credential: {error}") from error

    def _github(self, *arguments) -> str:
        try:
            result = subprocess.run(
                ["gh", *arguments], cwd=self.checkout,
                env={**os.environ, **self._credential(), "GH_PROMPT_DISABLED": "1"}, stdin=subprocess.DEVNULL,
                capture_output=True, encoding="utf-8", timeout=ANSWER_SECONDS, check=False)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise _no_answer("gh", error) from error
        if result.returncode:
            raise LibraryUnavailable(f"gh {arguments[0]} {arguments[1]} failed: {result.stderr.strip()[-300:]}")
        return result.stdout


def _no_answer(program: str, error: Exception) -> LibraryUnavailable:
    return LibraryUnavailable(f"{program} could not answer for the check library: {type(error).__name__}")


def of_instance(layout) -> CheckLibrary | None:
    """The library this instance shares, or None when its organisation file declares none."""
    org = org_config_mod.load_org_config(layout.project_root)
    settings = org_config_mod.check_library_settings(org)
    if settings is None:
        return None
    return CheckLibrary(check_namespace_mod.checks_dir(layout.project_root), settings, org.get("creds_path") or "")
