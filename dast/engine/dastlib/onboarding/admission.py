"""The one judgement of drafted targets: the session's own hand-in asks it, and so does the worker's acceptance."""

import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import TypeAdapter, ValidationError

from dastlib import atlassian
from dastlib.credentials_store import CredentialsStoreState, absent_credentials
from dastlib.domain.onboarding_models import (
    OnboardingClaim,
    OnboardingProposal,
    OnboardingTask,
    ProposalCheck,
    ProposalComponent,
    ProposalDescription,
    ProposalOutline,
    ProposedBinding,
    ProposedTarget,
)
from dastlib.gateway.integrators import check_publication_access
from dastlib.onboarding.research_models import (
    NOTES_FILE,
    PROPOSAL_FILE,
    ProposalText,
    ResearchAccount,
    ResearchDecision,
    ResearchDraft,
    ResearchResult,
    TargetText,
)
from dastlib.onboarding.resources import ResourceStore
from dastlib.onboarding.runtime import capability_for_binding, validate_binding_publication
from dastlib.onboarding.store import task_directory
from dastlib.registry.spec_models import SECTION_FIELDS, Auth, SourceEntry, model_problems
from dastlib.registry.target_bundles import (
    TARGET_FILE,
    TARGET_FILE_ERRORS,
    BundleInvalid,
    dependency_runbook_targets,
    read_target_payload,
    target_files,
)
from dastlib.registry.target_spec import TargetSpec
from dastlib.run import snapshot_sources
from dastlib.scenarios.registry import scenario_type_for
from dastlib.secret_scrub import RedactionStatus, credential_store_is_present
from dastlib.workflow.agent_result_models import AgentResultInvalid


@dataclass(frozen=True)
class _Judged:
    """A draft no check refuses, as it will be published."""

    directory: Path
    published: dict
    #: The engine added to the draft's own target file, so the published one is written from `published`.
    rewritten: bool
    replaces: str | None


class ProposalAdmission:
    """Judges the drafts a result names and turns them into the exact proposal the operator approves."""

    def __init__(self, runtime, publisher):
        self.runtime = runtime
        self.bundles = publisher.bundles
        self.store = publisher.store

    def drafts_directory(self, task: OnboardingTask) -> Path:
        """Where research keeps this task's targets between turns, one ordinary target directory each."""
        directory = task_directory(self.runtime.layout, task) / "drafts"
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        return directory

    def prepare_notes(self, task: OnboardingTask) -> Path:
        """Hand the notes research keeps to its next turn, without credential values a session may have written."""
        notes = self.drafts_directory(task) / NOTES_FILE
        text = notes.read_text(encoding="utf-8", errors="replace") if notes.exists() else task.research_notes
        notes.write_text(self.store.redactor(text), encoding="utf-8")
        return notes

    def add_note(self, task: OnboardingTask, text: str) -> None:
        """What the engine itself learned for the next turn."""
        with (self.drafts_directory(task) / NOTES_FILE).open("a", encoding="utf-8") as stream:
            stream.write(f"\n{self.store.redactor(text)}\n")

    def start_draft(self, task: OnboardingTask, target: str) -> Path:
        """An editable copy of an existing target, remembered with the revision it was taken from."""
        directory = self.drafts_directory(task) / target
        placed = task.placed_revisions(target)
        self._check_access(task, target, self.bundles.active_revision(target, known=placed))
        if os.path.lexists(directory):
            raise ValueError(f"{directory} already exists; move it out of the drafts, start again, "
                             "and carry your changes over")
        revision = self.bundles.checkout(target, directory, known=placed)
        base = self._base_file(task, target)
        base.parent.mkdir(exist_ok=True, mode=0o700)
        base.write_text(revision)
        return directory

    def _base_file(self, task, target) -> Path:
        return task_directory(self.runtime.layout, task) / "draft-bases" / target

    def _known_revisions(self, task, target) -> tuple[str, ...]:
        """What this task's draft already contains: the revision it was started from, and what it put there itself."""
        base = self._base_file(task, target)
        return tuple(dict.fromkeys((
            *([base.read_text()] if base.exists() else []),
            *task.placed_revisions(target),
        )))

    def admit(
        self, claim: OnboardingClaim, result: ResearchResult, *, redact: Callable[[str], str],
    ) -> OnboardingProposal | None:
        """The proposal a result makes, or None when it proposes nothing; refuses with everything found wrong."""
        if result.decision != ResearchDecision.PROPOSE:
            return None
        task = self.store.held_task(claim)
        refused, admitted = [], []
        text = None
        try:
            text = self._proposal_text(task)
        except ValueError as error:
            refused.extend(str(error).splitlines())
        for draft in result.drafts:
            try:
                judged = self._judge(task, draft, redact)
                if text is not None:
                    admitted.append(self._propose(draft, judged, _explained(text, draft.target, judged), redact))
            except ValueError as error:
                refused.extend(f"{draft.target}: {line}" for line in str(error).splitlines())
        if refused:
            raise AgentResultInvalid("\n".join(refused))
        targets, descriptions, checks = zip(*admitted, strict=True)
        return OnboardingProposal(
            summary=result.message,
            targets=targets,
            limitations=text.limitations,
            descriptions=descriptions,
            checks=tuple(check for group in checks for check in group),
        )

    def outline_files(self, task: OnboardingTask) -> dict[str, int]:
        """The files an outline is read from, with when each was last written."""
        drafts = self.drafts_directory(task)
        return {
            str(path): path.stat().st_mtime_ns
            for path in (drafts / PROPOSAL_FILE, *sorted(drafts.glob(f"*/{TARGET_FILE}"))) if path.is_file()
        }

    def outline(self, task: OnboardingTask) -> ProposalOutline | None:
        """What the drafts already say, however incomplete, or None before research explains a target.

        Raises ValueError for a file that cannot be read as it stands.
        """
        drafts = self.drafts_directory(task)
        if not (drafts / PROPOSAL_FILE).exists():
            return None
        text = self._proposal_text(task, complete=False)
        if not text.targets:
            return None
        descriptions, checks = [], []
        for target, explained in text.targets.items():
            file = drafts / target / TARGET_FILE
            try:
                payload = (read_target_payload(file) if file.exists()
                           else {"assets": [{"id": name} for name in explained.components]})
                descriptions.append(_description(target, payload, explained))
                checks += _told_checks(target, payload, explained)
            except (*TARGET_FILE_ERRORS, AttributeError, KeyError, TypeError) as error:
                raise ValueError(f"{target}/{TARGET_FILE} cannot be read: {error}") from error
        return ProposalOutline(limitations=text.limitations, descriptions=descriptions, checks=checks)

    def _proposal_text(self, task, *, complete=True) -> ProposalText:
        try:
            payload = read_target_payload(self.drafts_directory(task) / PROPOSAL_FILE)
            if not complete and isinstance(payload, dict):
                payload = {"targets": {}, "limitations": [], **payload}
            return ProposalText.model_validate(payload)
        except TARGET_FILE_ERRORS as error:
            raise ValueError(f"{PROPOSAL_FILE} cannot be read: {error}") from error
        except ValidationError as error:
            raise ValueError("\n".join(model_problems(error, PROPOSAL_FILE))) from error

    def _judge(self, task, draft: ResearchDraft, redact) -> _Judged:
        """Collect every refusal."""
        directory = self.drafts_directory(task) / draft.target
        try:
            files = target_files(directory)
            payload = read_target_payload(directory / TARGET_FILE)
        except (*TARGET_FILE_ERRORS, BundleInvalid) as error:
            raise ValueError(f"{TARGET_FILE} cannot be read: {error}") from error
        if not isinstance(payload, dict):
            raise ValueError(f"{TARGET_FILE} must contain a mapping")
        refused = [
            *self._identity_problems(task, draft, payload),
            *self._account_problems(task, draft, directory, files, payload),
            *self._tracker_problems(payload),
        ]
        replaces = None
        try:
            replaces = self._replaced_revision(task, draft.target)
        except ValueError as error:
            refused.append(str(error))
        try:
            published = self._with_archives(task, draft, payload)
        except ValueError as error:
            published = payload
            if not isinstance(error, ValidationError):  # A malformed source row is named by the spec validation.
                refused.append(str(error))
        refused += self._content_problems(directory, files, published, redact)
        refused += self._spec_problems(draft, published)
        if refused:
            raise ValueError("\n".join(dict.fromkeys(refused)))
        return _Judged(directory, published, published is not payload, replaces)

    def _propose(self, draft: ResearchDraft, judged: _Judged, text: TargetText, redact):
        """Freeze the judged draft and name it, its description and its checks for approval."""
        published = judged.published
        manifest = self.bundles.prepare(judged.directory, dependencies=self._dependencies(published),
                                        payload=published if judged.rewritten else None)
        binding = None
        if draft.binding is not None:
            capability = capability_for_binding(TargetSpec.from_mapping(published))
            binding = ProposedBinding(
                capability_revision=capability.capability_revision,
                schema_digest=capability.schema_digest,
                source_repo_key=draft.binding.source_repo_key,
                parameter_snapshot=draft.binding.parameters,
            )
        target = ProposedTarget(target=manifest.target, revision=manifest.revision,
                                replaces_revision=judged.replaces, binding=binding,
                                withheld_files=self._files_with_secrets(manifest.target, judged.replaces, redact))
        validate_binding_publication(self.bundles, target)
        return (target, _description(manifest.target, published, text),
                tuple(_told_checks(manifest.target, published, text)))

    def _identity_problems(self, task, draft, payload):
        if payload.get("name") != draft.target:
            yield f"the draft directory must carry the target's name, {payload.get('name')!r}"
        if (kind := scenario_type_for(payload)) != task.request.target_kind:
            yield f"scenario_type is {kind}, the operator asked for {task.request.target_kind}"

    def _account_problems(self, task, draft, directory, files, payload):
        """Saved accounts must exist; deferred accounts need a Phase 1 procedure.

        An account the draft keeps from the target it was made from is already approved, unless the setup it
        was approved with changed.
        """
        try:
            auth = Auth.model_validate(payload.get("auth") or {})
        except ValidationError:
            return  # Named by the spec validation.
        if auth.setup and not (auth.setup in files and (directory / auth.setup).read_bytes().strip()):
            yield "auth.setup must name a nonempty provisioning runbook in this draft"
        approved = [
            account for before in self._approved_sections(task, draft.target, "auth", Auth)
            if before.setup in (None, auth.setup) for account in before.accounts
        ]
        proposed = [(index, account) for index, account in enumerate(auth.accounts) if account not in approved]
        for index, account in proposed:
            try:
                ResearchAccount.model_validate(account.model_dump(exclude_unset=True))
            except ValidationError as error:
                yield from model_problems(error, f"auth.accounts[{index}]")
        references = {account.credential_ref for _index, account in proposed if account.credential_ref}
        deferred = [account.ref for _index, account in proposed if not account.credential_ref]
        if deferred and not auth.setup:
            yield (f"new or changed accounts without saved credentials ({', '.join(deferred)}) require auth.setup: "
                   "include the agreed account provisioning and login verification procedure")
        if not references:
            return
        absent, store = absent_credentials(sorted(references), self.runtime.settings.org.get("creds_path"))
        if store == CredentialsStoreState.UNREADABLE:
            yield "the external credential store cannot be read, so no credential_ref can be checked"
        elif absent:
            yield ("auth.accounts credential_ref is unavailable in the external credential store: "
                   + ", ".join(absent))

    def _tracker_problems(self, payload):
        if payload.get("tracker") and not atlassian.site_url(self.runtime.settings.org):
            yield ("tracker: this installation has no configured tracker transport; "
                   "omit the optional block and continue independent target research")

    def _spec_problems(self, draft, published):
        """What the specification itself refuses, and once it is valid, what it refers to."""
        invalid = self.bundles.validate(published)
        yield from invalid
        if invalid:
            return
        spec = TargetSpec.from_mapping(published)
        yield from self._repository_problems(spec)
        try:
            self._dependencies(published)
            if draft.binding is not None:
                capability_for_binding(spec)
        except ValueError as error:
            yield str(error)

    def _content_problems(self, directory, files, published, redact):
        """Everything that will be published is text without credential values, the engine's additions included."""
        for name in files:
            try:
                text = (directory / name).read_text(encoding="utf-8")
            except UnicodeDecodeError:
                yield f"{name} is not UTF-8 text"
                continue
            if redact(text) != text:
                yield f"{name} contains a credential value; use a credential reference"
        added = yaml.safe_dump(published.get("sources"), sort_keys=False, allow_unicode=True)
        if redact(added) != added:
            yield "sources, with the attachments' provenance, contain a credential value"

    def _files_with_secrets(self, target, revision, redact):
        """Files of the replaced version that hold credential values, or None when nobody could judge them."""
        if revision is None:
            return ()
        found = tuple(name for name, text in self.bundles.revision_files(target, revision).items()
                      if redact(text) != text)
        judged = (self.store.redactor.status == RedactionStatus.APPLIED
                  or not credential_store_is_present(self.runtime.layout.project_root))
        return found if judged else None

    def _replaced_revision(self, task, target):
        """What this name holds today, when this integrator may replace it and the draft was made from it."""
        known = self._known_revisions(task, target)
        current = self.bundles.active_revision(target, known=known)
        self._check_access(task, target, current)
        if current is not None and current not in known:
            raise ValueError(
                f"{target!r} is an existing target and this draft was not made from what it holds now; run "
                f"`dast onboarding start-draft {target}` and carry your changes over, or choose a new name"
            )
        return current

    def _check_access(self, task, target, current):
        """Refuse a name this integrator may not publish under, given what the name holds now."""
        self.store.check_target_owner(task.owner, target)
        connection = self.runtime.open_connection()
        try:
            check_publication_access(connection, integrator_id=int(task.owner), target=target,
                                     now=self.runtime.now(), replacing=task.replaces_other(target, current))
        finally:
            connection.close()

    def _repository_problems(self, spec):
        """Proposed Git references resolve in the instance source checkouts."""
        repositories = set(spec.repos or {}) | set(spec.recorded_repository_names())
        repositories.update(pin.resolve_from.repo for pin in spec.source_pin_entries()
                            if pin.resolve_from and pin.resolve_from.repo)
        for name in sorted(repositories):
            if not snapshot_sources.head_commit(self.runtime.layout.instance_root, spec.repos, name):
                yield f"source repository {name!r} has no readable Git commit"

    def _with_archives(self, task, draft, payload):
        """The target with the archive identities only the engine assigns; the draft itself is left as it is."""
        declared = TypeAdapter(list[SourceEntry]).validate_python(payload.get("sources") or [])
        approved = [
            row.archive for rows in self._approved_sections(task, draft.target, "sources", list[SourceEntry])
            for row in rows if row.archive is not None
        ]
        retained = ResourceStore(self.store).retain_sources(
            task, declared, draft.source_archives, project_root=self.runtime.layout.instance_root, approved=approved,
        )
        if retained == declared:
            return payload
        return {**payload, "sources": [row.model_dump(mode="json", exclude_unset=True) for row in retained]}

    def _approved_sections(self, task, target, section, model):
        """One section of each revision this draft was made from, where it is valid; one written by hand may not be."""
        for revision in self._known_revisions(task, target):
            try:
                yield TypeAdapter(model).validate_python(self.bundles.revision_payload(target, revision)[section])
            except (*TARGET_FILE_ERRORS, KeyError, TypeError, ValidationError):
                continue

    def _dependencies(self, payload):
        """Existing setup documents, from the same instance target catalog research read."""
        dependencies = {}
        for name in dependency_runbook_targets(payload):
            spec = self.runtime.load_spec(name)
            if spec is None:
                raise BundleInvalid(f"dependency setup target {name!r} is unavailable")
            dependencies[name] = Path(spec.directory)
        return dependencies


def _asset_ids(payload):
    return [asset["id"] for asset in payload.get("assets") or ()]


def _description(target, payload, text: TargetText) -> ProposalDescription:
    return ProposalDescription(
        target=target, description=payload.get("description") or "",
        scenario=scenario_type_for(payload), component_type=payload.get("component_type") or "", summary=text.summary,
        components=[ProposalComponent(asset=asset, purpose=text.components.get(asset, ""))
                    for asset in _asset_ids(payload)],
    )


def _told_checks(target, payload, text: TargetText) -> list[ProposalCheck]:
    return [check.model_copy(update={"purpose": text.checks.get(check.id, "")})
            for check in _proposal_checks(target, payload)]


def _explained(text: ProposalText, target, judged: _Judged) -> TargetText:
    """The target's explanations, when they cover exactly what the draft declares."""
    explained = text.targets.get(target)
    if explained is None:
        raise ValueError(f"{PROPOSAL_FILE} does not explain this target under `targets`")
    problems = []
    for field, declared, written in (
        ("components", _asset_ids(judged.published), explained.components),
        ("checks", [check.id for check in _proposal_checks(target, judged.published)], explained.checks),
    ):
        if missing := [name for name in declared if name not in written]:
            problems.append(f"{PROPOSAL_FILE} {field} does not explain {', '.join(missing)}")
        if unknown := [name for name in written if name not in declared]:
            problems.append(f"{PROPOSAL_FILE} {field} explains {', '.join(unknown)}, which {TARGET_FILE} lacks")
    if problems:
        raise ValueError("\n".join(problems))
    return explained


def _proposal_checks(target, payload):
    """Every check a drafted spec declares, target-level first and then each asset's, with its plan section."""
    owners = [("", payload), *((str(asset.get("id") or ""), asset) for asset in payload.get("assets") or ())]
    return [
        ProposalCheck(target=target, asset=asset_id, category=section, configuration=check)
        for asset_id, owner in owners
        for section, spec_field in SECTION_FIELDS.items()
        for check in owner.get(spec_field) or []
    ]
