"""Validate and land Phase-9 skill proposals for both attended and unattended runs.

GitPython is imported by the functions that land growth, not by this module: importing it runs `git`,
and this module is reached by every process that reads a run's queue, the gateway's among them.
"""

from __future__ import annotations

import dataclasses
import hashlib
import os
import subprocess
from pathlib import Path

from pydantic import ValidationError

from dastlib import authored_files, kernel as kernel_mod, run_folder, secret_scrub as secret_scrub_mod
from dastlib.domain import workflow_models as workflow_models_mod
from dastlib.domain.agent_execution_models import SkillAuditPayload, SkillAuditVerdict
from dastlib.domain.check_result_models import VerdictStatus
from dastlib.domain.workflow_models import EventLevel, JobStatus, WorkflowOperation
from dastlib.findings import check_publication as check_publication_mod
from dastlib.run import run_state_store as run_state_store_mod
from dastlib.workflow import handlers as handlers_mod, skill_arguments as skill_arguments_mod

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
class SkillProposal:
    """One proposed replacement, as both the producer gate and the lander accept it."""

    path: str
    destination: str
    content: str
    check_id: str
    #: The digest of the version the accepting audit compared `content` with; "" before an audit accepted it.
    replaces: str = ""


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


#: The verdict of a proposal no ruling reached. Not one of the auditor's two, because the auditor
#: never said it: it is this gate's answer to the absence of a ruling, and the absence of a
#: judgement is not a judgement in the proposal's favour.
UNAUDITED = SkillAuditVerdict.UNAUDITED


@dataclasses.dataclass(frozen=True)
class HeldProposal:
    """One proposal the audit did not accept, with what it said — the operator's half of a run."""

    path: str
    verdict: SkillAuditVerdict
    reason: str
    defects: tuple = ()

    def to_dict(self):
        # `defects` is listed because the artifact's readers — and the cases asserting it — compare
        # against a JSON array; everything else is the record's own fields, so adding one reaches
        # the operator's copy without a second place to remember.
        return dataclasses.asdict(self) | {"defects": list(self.defects)}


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


def skill_destination(project_root, relative):
    """The real path of the existing command skill `relative` names; ValueError for anything else."""
    root = os.path.realpath(skill_arguments_mod.commands_dir(project_root))
    lexical = Path(relative)
    destination = os.path.realpath(os.path.join(project_root, relative))
    if (
        lexical.is_absolute()
        or lexical.as_posix() != relative
        or lexical.parts[:len(skill_arguments_mod.COMMAND_ROOT)] != skill_arguments_mod.COMMAND_ROOT
        or os.path.commonpath((root, destination)) != root
        or not destination.endswith(".md")
        or not os.path.isfile(destination)
    ):
        raise ValueError(f"skill proposal path is not an existing command skill: {relative!r}")
    return destination


def validate_proposals(*, runs_dir, project_root, run_id, payload):
    """Return canonical proposals accepted by both the producer gate and the lander."""
    if (
        not isinstance(payload, dict)
        or payload.get("version") != 1
        or payload.get("run_id") != run_id
        or not isinstance(payload.get("proposals"), list)
    ):
        raise ValueError("Phase 9 skill-growth artifact is missing or invalid")
    vulnerable = {
        str(row.check_id or "")
        for row in check_publication_mod.recorded_results(runs_dir, run_id).rows
        if row.status == VerdictStatus.VULN
    }
    accepted = []
    destinations = set()
    for proposal in payload["proposals"]:
        if not isinstance(proposal, dict):
            raise ValueError("each skill-growth proposal must be an object")
        relative = str(proposal.get("path") or "")
        destination = skill_destination(project_root, relative)
        if destination in destinations:
            raise ValueError(f"skill proposal destination is duplicated: {relative!r}")
        content = proposal.get("content")
        if not isinstance(content, str) or not content.strip():
            raise ValueError(f"skill proposal {relative!r} has no complete replacement content")
        check_id = str(proposal.get("check_id") or "")
        if check_id not in vulnerable:
            raise ValueError(
                f"skill proposal {relative!r} is not tied to a vulnerable verdict from this run")
        destinations.add(destination)
        accepted.append(SkillProposal(
            path=relative, destination=destination, content=content, check_id=check_id))
    return accepted


# How many rulings one proposal may receive before the last one stands, counting only rulings
# ANSWERED — an interrupted handout does not spend a round. A revision sits between consecutive
# rulings, so a body the auditor keeps faulting is rewritten one time fewer than this.
#
# An answered round spends none of the job's retry budget — `RetryPolicy` bounds only handouts that ended
# without a result — so this alone decides how many rounds a proposal gets. A round that fails or is
# interrupted is the job's own retry, bounded there.
AUDIT_ROUNDS = 5


def _proposal_digest(proposed_path):
    return hashlib.sha256(str(proposed_path).encode("utf-8")).hexdigest()[:16]


def audit_job_id(proposed_path):
    """The id of the job that audits one proposal, and the name its ruling is stored under.

    One derivation, because the two sides of the gate are a pair: the dispatcher mints the job and this
    module reads the ruling back, and a second spelling would read every ruling as absent — which this
    gate reports as "unaudited" and holds the proposal back for.
    """
    return f"skill-audit-{_proposal_digest(proposed_path)}"


def revision_job_id(proposed_path):
    """The id of the job that answers an audit's defects in one proposal."""
    return f"skill-revise-{_proposal_digest(proposed_path)}"


def _answer_file(directory, job_id, answering_attempt):
    """Where one side of the loop stores what one of its attempts answered.

    Named by the attempt that answered it, which the ledger assigns — so the file a later attempt writes
    replaces the one that attempt wrote and nothing else. One file per attempt rather than one cell
    overwritten, because the loop's bound is "how many times was this judged" and a cell cannot say.
    """
    return os.path.join(directory, f"{job_id}.{int(answering_attempt)}.json")


def _answers_under(file_of, runs_dir, run_id, proposed_path, answerable_attempts):
    """Every answer one side of the loop produced, oldest first, from attempts the run can account for.

    One reader for both sides: they differ in which file they open and in nothing else, and two readers
    of one rule are how the two sides of a loop come to disagree about where it rests.
    """
    found = []
    for attempt in sorted(int(value) for value in answerable_attempts):
        payload = kernel_mod.json_file_or_default(
            file_of(runs_dir, run_id, proposed_path, attempt), None)
        if isinstance(payload, dict):
            found.append(payload)
    return found


def ruling_file(runs_dir, run_id, proposed_path, answering_attempt):
    """Where the ruling one attempt of the review answered is stored."""
    return _answer_file(
        run_folder.skill_audit_dir(runs_dir, run_id),
        audit_job_id(proposed_path), answering_attempt)


def rulings_for(runs_dir, run_id, proposed_path, answerable_attempts):
    """Return rulings for ledger-owned attempts, oldest first, as the model the auditor returned.

    Parsed back into `SkillAuditPayload` here because this is the only reader of that file: stored
    as a bare dict it was read by `.get`, so a field the writer renamed came back as an empty reason
    and no defects — which is indistinguishable from the proposal nobody ruled on.

    A stored ruling that no longer validates raises rather than being dropped. This same list is the
    audit loop's only bound — it stops at `AUDIT_ROUNDS` rulings — so a ruling silently missing from
    it is a round that was paid for and does not count, and the loop hands out another session for
    ever. The engine wrote the file, so it failing to read back is a fault of ours, and a fault that
    stops one run is cheaper than one that cannot stop at all.
    """
    found = []
    for payload in _answers_under(ruling_file, runs_dir, run_id, proposed_path, answerable_attempts):
        try:
            found.append(SkillAuditPayload.model_validate(payload))
        except ValidationError as invalid:
            raise ValueError(
                f"stored skill audit ruling {len(found) + 1} for {proposed_path!r} does not read "
                f"back as a ruling: {invalid}") from invalid
    return found


def ruling_accepts(ruling):
    """Return whether a ruling accepts its subject."""
    return ruling is not None and ruling.verdict == SkillAuditVerdict.ACCEPT


def revision_file(runs_dir, run_id, proposed_path, answering_attempt):
    """Return the record of which ruling an author attempt answered."""
    return _answer_file(
        run_folder.skill_revision_dir(runs_dir, run_id),
        revision_job_id(proposed_path), answering_attempt)


def revisions_for(runs_dir, run_id, proposed_path, answerable_attempts):
    """The answers recorded on one proposal, oldest first, from attempts the run can account for.

    `rulings_for`'s rule for the other side of the loop, and for its reason: what the run accounts for is
    the ledger's answer, so a file naming anything else does not move the loop on.
    """
    return _answers_under(revision_file, runs_dir, run_id, proposed_path, answerable_attempts)


def audited_proposals(*, runs_dir, project_root, run_id, payload):
    """The validated proposals an independent audit accepted, and why each of the others is held back.

    Separate from `validate_proposals`, which answers whether a proposal is well-formed and tied to this
    run — the question the closer's own result is settled against, before any audit exists. This answers
    whether the body may be written into the corpus, which `.claude/commands/audit-check.md` is the rubric
    for and `dast-skill-auditor` applies. A proposal with no ruling is held back rather than applied: the
    corpus is read by every later run, so the absence of a judgement is not a judgement in its favour.
    """
    validated = validate_proposals(
        runs_dir=runs_dir, project_root=project_root, run_id=run_id, payload=payload)
    applied, held = [], []
    for proposal in validated:
        # A ruling naming an attempt the ledger never assigned is not one this run produced. The rule and
        # the lookup are the ledger's own, so the loop and this gate cannot come to disagree about which
        # ruling is the last one.
        answered = answered_rulings(runs_dir, run_id, proposal.path)
        ruling = answered[-1] if answered else None
        if ruling_accepts(ruling):
            applied.append(dataclasses.replace(proposal, replaces=ruling.replaces))
        elif ruling is None:
            held.append(HeldProposal(path=proposal.path, verdict=UNAUDITED,
                                     reason="no skill audit ruled on this proposal"))
        else:
            held.append(HeldProposal(
                path=proposal.path,
                verdict=ruling.verdict,
                reason=ruling.reason,
                defects=tuple(defect.model_dump(mode="json") for defect in ruling.defects),
            ))
    return applied, tuple(held)


def answered_rulings(runs_dir, run_id, proposed_path):
    """Every ruling answered on one proposal so far, oldest first, bounded by the audits the ledger handed out."""
    ledger = kernel_mod.json_file_or_default(run_folder.workflow_jobs_file(runs_dir, run_id), {})
    return rulings_for(
        runs_dir, run_id, proposed_path,
        workflow_models_mod.answerable_attempts(
            workflow_models_mod.handouts_of(ledger, audit_job_id(proposed_path))))


def _draft_file(runs_dir, run_id, job_id, proposed_path):
    """Where one job's working copy of a body is: one per ruling answered, so a new ruling starts a new copy.

    Placed by its path under the command root: the client refuses an edit of any file below a `.claude` directory.
    """
    return os.path.join(
        run_folder.check_work_dir(runs_dir, run_id, job_id),
        f"ruling-{len(answered_rulings(runs_dir, run_id, proposed_path))}",
        os.path.relpath(proposed_path, os.path.join(*skill_arguments_mod.COMMAND_ROOT)))


def proposal_for(growth, path):
    """The one row of a skill-growth artifact that proposes a body for `path`; ValueError when it holds none or two."""
    rows = growth.get("proposals") if isinstance(growth, dict) else None
    named = [row for row in (rows if isinstance(rows, list) else ())
             if isinstance(row, dict) and str(row.get("path") or "") == path]
    if len(named) != 1:
        raise ValueError(f"the skill-growth artifact does not hold one proposal for {path!r}")
    return named[0]


def open_draft(*, runs_dir, project_root, run_id, job_id, path):
    """The file a session edits to propose a body for `path`, holding the body now proposed or else the current one.

    A draft already open is returned as it stands: a repeated attempt keeps the edits the last one made.
    """
    destination = skill_destination(project_root, path)
    draft = _draft_file(runs_dir, run_id, job_id, path)
    if not os.path.lexists(draft):
        try:
            body = _proposed_body(runs_dir, run_id, path)
        except ValueError:
            body = kernel_mod.read_text(destination)
        os.makedirs(os.path.dirname(draft), exist_ok=True)
        kernel_mod.atomic_write(draft, body)
    return draft


def _proposed_body(runs_dir, run_id, path):
    growth = kernel_mod.json_file_or_default(run_folder.skill_growth_file(runs_dir, run_id), None)
    return proposal_for(growth, path)["content"]


def drafted_body(*, runs_dir, project_root, run_id, job_id, path):
    """The body in a job's draft for `path`, as written; ValueError when there is none or it changes nothing.

    What it must change is the body an audit rejected, and before any ruling the skill itself: a close that
    failed has stored its own proposal, which its next attempt may return unchanged.
    """
    destination = skill_destination(project_root, path)
    try:
        draft = _draft_file(runs_dir, run_id, job_id, path)
        authored_files.regular_file_inside(run_folder.check_work_dir(runs_dir, run_id, job_id), draft)
        body = Path(draft).read_text(encoding="utf-8")
    except (OSError, ValueError) as error:
        raise ValueError(f"no readable draft of {path!r}: {error}") from error
    ruled = answered_rulings(runs_dir, run_id, path)
    if body == (_proposed_body(runs_dir, run_id, path) if ruled else kernel_mod.read_text(destination)):
        raise ValueError(f"the draft of {path!r} is unchanged: {draft}")
    return body


def revised_proposals(*, runs_dir, project_root, run_id, path, content):
    """The proposal set with `content` as the body of the one proposal `path` names; ValueError when refused.

    The proposal set keeps one writer per fact: the closer decides WHICH files this run proposes, and a
    revision replaces the body of exactly the one its job names. Nothing else in the artifact moves, so
    the tie to a confirmed verdict stays the closer's statement rather than becoming the reviser's.

    Checked by `validate_proposals`, so a revision cannot change a destination the audit was asked about.
    """
    payload = kernel_mod.json_file_or_default(run_folder.skill_growth_file(runs_dir, run_id), None)
    named = proposal_for(payload, path)
    revised = {
        **payload,
        "proposals": [
            {**row, "content": content} if row is named else row
            for row in payload["proposals"]
        ],
    }
    validate_proposals(
        runs_dir=runs_dir, project_root=project_root, run_id=run_id, payload=revised)
    return revised


def replace_proposal_body(*, runs_dir, project_root, run_id, path, content):
    """Store the revised body of one proposal.

    `content` is stored as given, so the caller redacts it: this writes a durable, backed-up artifact, and
    what reaches it is a body an agent authored.
    """
    kernel_mod.jdump(run_folder.skill_growth_file(runs_dir, run_id), revised_proposals(
        runs_dir=runs_dir, project_root=project_root, run_id=run_id, path=path, content=content))


def _run_blocking_reason(layout, run_id):
    """Why this run may not write the corpus now, or "" when nothing in the run stops it."""
    if os.path.exists(run_folder.stop_sentinel_file(layout.runs_dir, run_id)):
        return "the run was stopped"
    if not run_state_store_mod.load_run_state(layout.runs_dir, run_id).audit_done:
        return "the run did not complete its audit"
    ledger = workflow_models_mod.JobLedger.model_validate(
        kernel_mod.json_file_or_default(run_folder.workflow_jobs_file(layout.runs_dir, run_id), {}))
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
    of record in the same place; a second exit that skipped the artifact is how one of the two
    outcomes became invisible to everyone reading the run folder afterwards.
    """
    kernel_mod.jdump(
        run_folder.artifact_file(layout.runs_dir, run_id, "skill-growth-apply.json"),
        result.to_dict())
    if event:
        if result.fault:
            event(WorkflowOperation.STAGE_DEGRADED,
                  f"Phase 9 · skill growth could not be settled: {result.fault}",
                  level=EventLevel.ERROR)
        elif result.skipped_reason:
            event(WorkflowOperation.STAGE_DEGRADED,
                  f"Phase 9 · skill growth preserved but not applied: {result.skipped_reason}",
                  level=EventLevel.WARN)
        elif result.applied:
            event(WorkflowOperation.STAGE_COMPLETED,
                  f"Phase 9 · landed {len(result.applied)} skill update(s)"
                  + (f"; {len(result.held)} held back by the audit" if result.held else ""))
        else:
            event(WorkflowOperation.STAGE_COMPLETED,
                  f"Phase 9 · no audited skill growth to land; {len(result.held)} held back"
                  if result.held else "Phase 9 · no confirmed skill growth to land")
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
        return _land(layout, run_id, event)
    except land_faults() as fault:
        _record(layout, run_id,
                SkillGrowthResult(run_id=run_id, fault=f"{type(fault).__name__}: {fault}"), event)
        raise


def _land(layout, run_id, event):
    """Settle this run's growth, leaving every fault to the caller that records it."""
    from git import Repo

    source = run_folder.skill_growth_file(layout.runs_dir, run_id)
    # `json_if_present` is the reader that tells an absent artifact from an unreadable one, which is
    # the distinction this caller turns on: skill growth is optional, so an absent artifact becomes
    # an explicit empty proposal and the phase settles, while an artifact that exists and does not
    # parse refuses — replacing it would destroy the proposal this call was asked to land.
    payload = kernel_mod.json_if_present(source, None)
    if payload is None:
        payload = {"version": 1, "run_id": run_id, "proposals": []}
        kernel_mod.jdump(source, payload)
    proposals, held = audited_proposals(
        runs_dir=layout.runs_dir,
        project_root=layout.project_root,
        run_id=run_id,
        payload=payload,
    )
    blocked = _run_blocking_reason(layout, run_id)
    if blocked:
        return _record(layout, run_id,
                       SkillGrowthResult(run_id=run_id, held=held, skipped_reason=blocked), event)

    redactor = secret_scrub_mod.project_redactor(layout.project_root, layout.database_path)
    if not proposals:
        return _record(layout, run_id, SkillGrowthResult(run_id=run_id, held=held), event)

    owned = _repository_proposals(proposals)
    roots = {row.repository for row in owned}
    if len(roots) != 1:
        return _record(layout, run_id, SkillGrowthResult(
            run_id=run_id, held=held,
            skipped_reason="the proposals span Git repositories; an atomic landing requires one owning repository",
        ), event)
    repository_root = owned[0].repository
    expected = {row.relative: redactor(row.proposal.content).encode("utf-8") for row in owned}

    if event:
        event(WorkflowOperation.STAGE_STARTED,
              f"Phase 9 · validating {len(expected)} skill-growth proposal(s)")
    relatives = sorted(expected)
    with Repo(repository_root) as repository:
        originals = {relative: _head_bytes(repository, relative) for relative in relatives}
        untracked = [relative for relative in relatives if originals[relative] is None]
        if untracked:
            return _record(layout, run_id, SkillGrowthResult(
                run_id=run_id, held=held,
                skipped_reason=f"a proposed skill is not tracked at HEAD: {untracked[0]}"), event)
        outdated = {row.relative for row in owned if _changed_since_its_audit(row, originals, expected)}
        if outdated:
            held += tuple(HeldProposal(path=row.proposal.path, verdict=SkillAuditVerdict.ACCEPT,
                                       reason="the file was changed after this body was audited against it")
                          for row in owned if row.relative in outdated)
            relatives = [relative for relative in relatives if relative not in outdated]
            if not relatives:
                return _record(layout, run_id, SkillGrowthResult(run_id=run_id, held=held), event)
            originals, expected = ({relative: bodies[relative] for relative in relatives}
                                   for bodies in (originals, expected))
        blocked = _tree_blocking_reason(repository, relatives, originals, expected)
        if blocked:
            return _record(layout, run_id,
                           SkillGrowthResult(run_id=run_id, held=held, skipped_reason=blocked), event)
        committed = _commit_updates(repository, run_id, originals, expected)
    applied = tuple(sorted(row.proposal.path for row in owned if row.relative in committed))
    return _record(layout, run_id,
                   SkillGrowthResult(run_id=run_id, applied=applied, held=held), event)
