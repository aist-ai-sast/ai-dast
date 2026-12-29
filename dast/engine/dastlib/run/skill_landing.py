"""Land the skill bodies a run's audit accepted, as one commit in the repository that owns them.

GitPython is imported by the functions that use it, not by this module: importing it runs `git`, and the
command registry that imports this module serves processes that never land anything.
"""

from __future__ import annotations

import dataclasses
import os
import subprocess
from pathlib import Path

from dastlib import (
    kernel as kernel_mod,
    ledger_view as ledger_view_mod,
    run_folder,
    secret_scrub as secret_scrub_mod,
)
from dastlib.domain.agent_execution_models import SkillAuditVerdict, SkillGrowthArtifact
from dastlib.domain.workflow_models import EventLevel, JobStatus, WorkflowOperation
from dastlib.run import run_state_store as run_state_store_mod
from dastlib.run.skill_updates import HeldProposal, SkillProposal, audited_proposals, stored_growth
from dastlib.workflow import handlers as handlers_mod

#: Every git call here asks the local repository for one value or commits a handful of files, so its
#: duration does not follow the size of any input and it states its own cap rather than taking the
#: collection backstop. What the cap is really for is the call that will never answer: a commit hook
#: that waits, a gpg pinentry with no terminal, a credential prompt. This runs in the finalizer, the
#: last thing between the run and its terminal outcome, so a git that hangs holds the whole run.
GIT_SECONDS = 120


def _git(repository, *args, text=True):
    """One git command in `repository`, bounded so it cannot hold the finalizer. A non-zero exit is
    answered, not raised: every caller decides what that exit means."""
    status, stdout, stderr = repository.git.execute(
        ["git", *args],
        with_extended_output=True,
        with_exceptions=False,
        kill_after_timeout=GIT_SECONDS,
        stdout_as_string=text,
        strip_newline_in_stdout=False,
    )
    return subprocess.CompletedProcess(args, status, stdout, stderr)


@dataclasses.dataclass(frozen=True)
class RepositoryProposal:
    """A validated engine-relative proposal located in its owning Git working tree."""

    repository: str
    relative: str
    proposal: SkillProposal


def _repository_proposals(proposals: list[SkillProposal]) -> tuple[RepositoryProposal, ...]:
    from git import GitError, Repo

    owned = []
    for proposal in proposals:
        try:
            with Repo(Path(proposal.destination).parent, search_parent_directories=True) as repository:
                root = Path(repository.working_tree_dir).resolve()
        except GitError as error:
            raise ValueError("skill update cannot resolve the file's owning Git repository") from error
        owned.append(RepositoryProposal(
            repository=str(root), relative=Path(proposal.destination).relative_to(root).as_posix(), proposal=proposal,
        ))
    return tuple(owned)


@dataclasses.dataclass(frozen=True)
class SkillGrowthResult:
    """What Phase 9 did with this run's growth, as the run records it and both callers read it.

    The three outcomes are distinct and all three are recorded: a run or a tree that may not be
    written now carries `skipped_reason` and the proposal is preserved; a fault — an artifact that
    does not validate, a git transaction that failed — carries `fault` and also leaves `land` by
    raising, because a fault is not an answer the caller may act on. `ok` says which kind it is.
    """

    run_id: str
    applied: tuple = ()
    held: tuple = ()
    skipped_reason: str = ""
    fault: str = ""
    version: int = 1

    @property
    def ok(self):
        return not self.fault

    def to_dict(self):
        stored = {"version": self.version, "run_id": self.run_id, "ok": self.ok,
                  "applied": list(self.applied), "held": [row.to_dict() for row in self.held]}
        if self.skipped_reason:
            stored["skipped_reason"] = self.skipped_reason
        if self.fault:
            stored["fault"] = self.fault
        return stored


def _run_blocking_reason(layout, run_id):
    """Why this run may not write the corpus now, or "" when nothing in the run stops it."""
    if os.path.exists(run_folder.stop_sentinel_file(layout.runs_dir, run_id)):
        return "the run was stopped"
    if not run_state_store_mod.load_run_state(layout.runs_dir, run_id).audit_done:
        return "the run did not complete its audit"
    ledger = ledger_view_mod.projected_ledger(layout.runs_dir, run_id)
    published = any(
        job.job_id == handlers_mod.PUBLISH_HANDLER_ID and job.status == JobStatus.COMPLETED for job in ledger.jobs
    )
    if not published:
        return "the run did not durably publish Phase 8"
    return ""


def _tree_blocking_reason(repository, relatives, originals, expected):
    """Why the working tree may not be transacted on now, or "" when it may.

    The operator's own edit to a destination is a fact about their tree rather than about this run,
    and it clears on its own, so it is classified here beside the run's own reasons rather than
    raised: one classifier means one record, one sentence and one answer for both callers.
    """
    # Asked before the transaction rather than discovered inside it: an account git cannot build a
    # committer identity for is a standing fact of the host, so it belongs with the reasons that
    # preserve the proposal. Discovered at `git commit` it would instead be a fault, and a run on
    # that host would fail its terminal stage every time with the growth neither applied nor kept.
    identity = _git(repository, "var", "GIT_COMMITTER_IDENT")
    if identity.returncode != 0:
        return "this account has no git committer identity, so the landing cannot be committed"
    staged = _git(repository, "diff", "--cached", "--quiet", "--", *relatives)
    if staged.returncode == 1:
        return "a proposed skill has staged changes; the operator's index is not ours to replace"
    if staged.returncode != 0:
        raise ValueError(f"skill update index inspection failed: {staged.stderr.strip()}")
    for relative in relatives:
        current = Path(repository.working_tree_dir, relative).read_bytes()
        if current not in (originals[relative], expected[relative]):
            return f"a proposed skill has uncommitted changes: {relative}"
    return ""


def _changed_since_its_audit(row, originals, expected):
    """Whether the committed file is neither the version this body was judged against nor the body itself."""
    committed = originals[row.relative]
    return bool(row.proposal.replaces) and committed != expected[row.relative] and (
        kernel_mod.canonical_digest(committed.decode("utf-8")) != row.proposal.replaces)


def _head_bytes(repository, relative):
    """The committed bytes of one destination, or `None` when it is untracked.

    An untracked destination is the same class of fact as an edited one — the tree is not in a state
    this transaction can undo — so the caller reads `None` as a reason to preserve rather than write.
    A git that cannot answer at all is a fault and raises, because "this is not a repository" and
    "that one file is not committed" ask the operator for different things.
    """
    tracked = _git(repository, "ls-files", "--error-unmatch", "--", relative)
    if tracked.returncode != 0:
        if _git(repository, "rev-parse", "--git-dir").returncode != 0:
            raise ValueError(f"skill update cannot read the repository: {tracked.stderr.strip()}")
        return None
    result = _git(repository, "show", f"HEAD:{relative}", text=False)
    if result.returncode != 0:
        raise ValueError(f"skill update cannot read HEAD for {relative!r}")
    return result.stdout


def _rollback(repository, originals):
    paths = sorted(originals)
    reset = _git(repository, "reset", "-q", "HEAD", "--", *paths)
    for relative in paths:
        Path(repository.working_tree_dir, relative).write_bytes(originals[relative])
    status = _git(repository, "status", "--porcelain", "--", *paths)
    if reset.returncode != 0 or status.returncode != 0 or status.stdout.strip():
        raise RuntimeError("skill update transaction rollback did not restore its exact paths")


def _write_skill(project_root, relative, content):
    """Replace one skill with the accepted body, atomically.

    Runs overlap on a host, and a skill is inlined by whatever session reads it next, so a
    truncate-then-write leaves a window where that reader takes half a body and proceeds on it.
    """
    kernel_mod.atomic_write(os.path.join(project_root, relative), content.decode("utf-8"))


def _commit_updates(repository, run_id, originals, expected):
    """Replace the destinations and commit them, or restore every byte and raise.

    The one unit that touches the repository, so what it means to land a body — write, stage, commit,
    and on any failure put the tree back exactly as it was — is decided here and nowhere else. It
    raises on a git fault, because a fault is a fact about this run rather than a reason to preserve.
    """
    relatives = sorted(expected)
    if all(originals[relative] == expected[relative] for relative in relatives):
        return tuple(relatives)
    try:
        for relative in relatives:
            _write_skill(repository.working_tree_dir, relative, expected[relative])
        added = _git(repository, "add", "--", *relatives)
        if added.returncode != 0:
            raise ValueError(f"skill update staging failed: {added.stderr.strip()}")
        # `-z` because this output is fed straight back as a pathspec: the line-oriented form
        # quotes a non-ASCII path and splits one containing a newline, and either names a file that
        # does not exist.
        staged = _git(repository, "diff", "--cached", "--name-only", "-z", "--", *relatives)
        if staged.returncode != 0:
            raise ValueError(f"staged skill update inspection failed: {staged.stderr.strip()}")
        applied = tuple(path for path in staged.stdout.split("\0") if path)
        if applied:
            committed = _git(
                repository, "commit", "-m",
                f"Apply skill updates proposed by run {run_id}", "--", *applied)
            if committed.returncode != 0:
                raise ValueError(f"skill update commit failed: {committed.stderr.strip()}")
        return applied
    except BaseException:
        _rollback(repository, originals)
        raise


def _record(layout, run_id, result, event):
    """Write the run's statement of what Phase 9 did with its growth, and say it once.

    Every exit of `land` lands here, so a run that preserved and a run that wrote leave the same kind
    of record in the same place.
    """
    kernel_mod.jdump(
        run_folder.skill_growth_outcome_file(layout.runs_dir, run_id), result.to_dict())
    if event:
        if result.fault:
            event(WorkflowOperation.STAGE_DEGRADED,
                  f"Skill growth could not be settled: {result.fault}",
                  level=EventLevel.ERROR)
        elif result.skipped_reason:
            event(WorkflowOperation.STAGE_DEGRADED,
                  f"Skill growth preserved but not applied: {result.skipped_reason}",
                  level=EventLevel.WARN)
        elif result.applied:
            event(WorkflowOperation.STAGE_COMPLETED,
                  f"Landed {len(result.applied)} skill update(s)"
                  + (f"; {len(result.held)} held back by the audit" if result.held else ""))
        else:
            event(WorkflowOperation.STAGE_COMPLETED,
                  f"No audited skill growth to land; {len(result.held)} held back"
                  if result.held else "No confirmed skill growth to land")
    return result


def land_faults():
    """Every fault `land` records and raises, so a caller reporting them catches exactly these."""
    from git import GitError

    return OSError, ValueError, RuntimeError, GitError


def land(*, layout, run_id, event=None):
    """Apply what the audit accepted, preserve what it held, and record which happened.

    Phase 9's own stage calls this, so a body the review settled reaches the corpus in the run that
    learned it; `dast apply-skill-growth` calls it again for a run whose stage preserved instead.
    Both read one answer: `audited_proposals` is the gate, read here rather than trusted from
    earlier, and every reason the corpus may not be written now comes back as `skipped_reason`.

    A fault is recorded before it is raised. What Phase 9 did with its growth is read out of the run
    folder, by an operator and by a later re-attempt, and a fault that wrote nothing there is the one
    outcome neither of them could see.
    """
    try:
        result = _land(layout, run_id, event)
    except land_faults() as fault:
        _record(layout, run_id,
                SkillGrowthResult(run_id=run_id, fault=f"{type(fault).__name__}: {fault}"), event)
        raise
    return _record(layout, run_id, result, event)


def _land(layout, run_id, event) -> SkillGrowthResult:
    """Settle this run's growth, leaving its outcome and every fault to the caller that records them."""
    from git import Repo

    proposals, held = audited_proposals(
        runs_dir=layout.runs_dir,
        project_root=layout.project_root,
        run_id=run_id,
        growth=_owed_growth(layout, run_id),
    )
    blocked = _run_blocking_reason(layout, run_id)
    if blocked or not proposals:
        return SkillGrowthResult(run_id=run_id, held=held, skipped_reason=blocked)

    owned = _repository_proposals(proposals)
    if len({row.repository for row in owned}) != 1:
        return SkillGrowthResult(
            run_id=run_id, held=held,
            skipped_reason="the proposals span Git repositories; an atomic landing requires one owning repository")
    redactor = secret_scrub_mod.project_redactor(layout.project_root, layout.database_path)
    expected = {row.relative: redactor(row.proposal.content).encode("utf-8") for row in owned}
    if event:
        event(WorkflowOperation.STAGE_STARTED,
              f"Validating {len(expected)} skill-growth proposal(s)")
    with Repo(owned[0].repository) as repository:
        return _land_bodies(repository, run_id, owned, expected, held)


def _owed_growth(layout, run_id) -> SkillGrowthArtifact:
    """This run's proposals; skill growth is optional, so an absent artifact becomes an explicit empty one.

    One that is there and unreadable refuses: replacing it would destroy the proposal this call was asked to land.
    """
    source = run_folder.skill_growth_file(layout.runs_dir, run_id)
    if os.path.exists(source):
        return stored_growth(layout.runs_dir, run_id)
    growth = SkillGrowthArtifact(run_id=run_id)
    kernel_mod.jdump(source, growth.model_dump(mode="json"))
    return growth


def _land_bodies(repository, run_id, owned, expected, held) -> SkillGrowthResult:
    """Commit the bodies whose files are still what their audit read, in the one repository that owns them."""
    originals = {relative: _head_bytes(repository, relative) for relative in sorted(expected)}
    untracked = next((relative for relative, body in originals.items() if body is None), None)
    if untracked:
        return SkillGrowthResult(
            run_id=run_id, held=held, skipped_reason=f"a proposed skill is not tracked at HEAD: {untracked}")
    outdated = {row.relative for row in owned if _changed_since_its_audit(row, originals, expected)}
    held += tuple(HeldProposal(path=row.proposal.path, verdict=SkillAuditVerdict.ACCEPT,
                               reason="the file was changed after this body was audited against it")
                  for row in owned if row.relative in outdated)
    originals, expected = ({relative: bodies[relative] for relative in originals if relative not in outdated}
                           for bodies in (originals, expected))
    blocked = _tree_blocking_reason(repository, list(originals), originals, expected) if originals else ""
    if blocked or not originals:
        return SkillGrowthResult(run_id=run_id, held=held, skipped_reason=blocked)
    committed = _commit_updates(repository, run_id, originals, expected)
    return SkillGrowthResult(
        run_id=run_id, held=held,
        applied=tuple(sorted(row.proposal.path for row in owned if row.relative in committed)))
