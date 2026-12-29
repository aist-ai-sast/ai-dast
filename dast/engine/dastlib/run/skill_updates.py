"""The skill bodies a run proposes: their validation, the rulings on them and the drafts they are revised in."""

from __future__ import annotations

import dataclasses
import hashlib
import os
from pathlib import Path

from pydantic import ValidationError

from dastlib import (
    authored_files,
    kernel as kernel_mod,
    run_folder,
)
from dastlib.domain import workflow_models as workflow_models_mod
from dastlib.domain.agent_execution_models import (
    SkillAuditPayload,
    SkillAuditVerdict,
    SkillGrowthArtifact,
    SkillGrowthProposal,
)
from dastlib.domain.check_result_models import VerdictStatus
from dastlib.findings import check_publication as check_publication_mod
from dastlib.run import lifecycle as lifecycle_mod
from dastlib.workflow import skill_arguments as skill_arguments_mod


@dataclasses.dataclass(frozen=True)
class SkillProposal:
    """One proposed replacement, as both the producer gate and the lander accept it."""

    path: str
    destination: str
    content: str
    check_id: str
    #: The digest of the version the accepting audit compared `content` with; "" before an audit accepted it.
    replaces: str = ""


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


def stored_growth(runs_dir, run_id) -> SkillGrowthArtifact:
    """The proposals this run holds; ValueError when they are absent or unreadable."""
    return SkillGrowthArtifact.model_validate(
        kernel_mod.json_if_present(run_folder.skill_growth_file(runs_dir, run_id), None))


def validate_proposals(*, runs_dir, project_root, run_id, growth: SkillGrowthArtifact):
    """Return canonical proposals accepted by both the producer gate and the lander."""
    if growth.run_id != run_id:
        raise ValueError(f"the skill-growth artifact belongs to run {growth.run_id!r}")
    vulnerable = {
        str(row.check_id or "")
        for row in check_publication_mod.recorded_results(runs_dir, run_id).rows
        if row.status == VerdictStatus.VULN
    }
    accepted = []
    destinations = set()
    for proposal in growth.proposals:
        destination = skill_destination(project_root, proposal.path)
        if destination in destinations:
            raise ValueError(f"skill proposal destination is duplicated: {proposal.path!r}")
        if not proposal.content.strip():
            raise ValueError(f"skill proposal {proposal.path!r} has no complete replacement content")
        if not proposal.check_id or proposal.check_id not in vulnerable:
            raise ValueError(
                f"skill proposal {proposal.path!r} is not tied to a vulnerable verdict from this run")
        destinations.add(destination)
        accepted.append(SkillProposal(
            path=proposal.path, destination=destination, content=proposal.content, check_id=proposal.check_id))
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


def audited_proposals(*, runs_dir, project_root, run_id, growth: SkillGrowthArtifact):
    """The validated proposals an independent audit accepted, and why each of the others is held back.

    Separate from `validate_proposals`, which answers whether a proposal is well-formed and tied to this
    run — the question the closer's own result is settled against, before any audit exists. This answers
    whether the body may be written into the corpus, which `.claude/commands/audit-check.md` is the rubric
    for and `dast-skill-auditor` applies. A proposal with no ruling is held back rather than applied: the
    corpus is read by every later run, so the absence of a judgement is not a judgement in its favour.
    """
    validated = validate_proposals(
        runs_dir=runs_dir, project_root=project_root, run_id=run_id, growth=growth)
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


def proposal_for(growth: SkillGrowthArtifact, path) -> SkillGrowthProposal:
    """The one proposal for `path`; ValueError when the run holds none or two."""
    named = [row for row in growth.proposals if row.path == path]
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
    return proposal_for(stored_growth(runs_dir, run_id), path).content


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


def revised_proposals(*, runs_dir, project_root, run_id, path, content) -> SkillGrowthArtifact:
    """The proposal set with `content` as the body of the one proposal `path` names; ValueError when refused.

    The proposal set keeps one writer per fact: the closer decides WHICH files this run proposes, and a
    revision replaces the body of exactly the one its job names. Nothing else in the artifact moves, so
    the tie to a confirmed verdict stays the closer's statement rather than becoming the reviser's.

    Checked by `validate_proposals`, so a revision cannot change a destination the audit was asked about.
    """
    growth = stored_growth(runs_dir, run_id)
    named = proposal_for(growth, path)
    revised = growth.model_copy(update={"proposals": [
        row.model_copy(update={"content": content}) if row is named else row for row in growth.proposals]})
    validate_proposals(runs_dir=runs_dir, project_root=project_root, run_id=run_id, growth=revised)
    return revised


def replace_proposal_body(*, runs_dir, project_root, run_id, path, content):
    """Store the revised body of one proposal.

    `content` is stored as given, so the caller redacts it: this writes a durable, backed-up artifact, and
    what reaches it is a body an agent authored. One file holds every proposal and revisions settle side by
    side, so it is read and replaced under the run's lock.
    """
    with lifecycle_mod.transaction(runs_dir, run_id):
        kernel_mod.atomic_jdump(run_folder.skill_growth_file(runs_dir, run_id), revised_proposals(
            runs_dir=runs_dir, project_root=project_root, run_id=run_id, path=path, content=content,
        ).model_dump(mode="json"))
