"""What the operator reads before approving: facts, checks, files and limitations of the exact proposed revisions."""

import logging
import os
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from dastlib.domain.onboarding_models import (
    BlockKind,
    DocumentBlock,
    DocumentTab,
    LimitationImportance,
    Notice,
    NoticeLevel,
    OnboardingProposal,
    ProposalLimitation,
    ProposalOutline,
    ProposedTarget,
)
from dastlib.domain.plan_models import PlanSection
from dastlib.domain.target_context_models import UnavailablePolicy
from dastlib.registry.target_bundles import TARGET_FILE_ERRORS, BundleInvalid, TargetBundleStore
from dastlib.registry.target_spec import SpecDeclarationInvalid, TargetSpec

logger = logging.getLogger(__name__)


class FileChange(StrEnum):
    ADDED = "added"
    CHANGED = "changed"
    REMOVED = "removed"
    UNCHANGED = "unchanged"


WITHHELD = "The earlier text of this file is not shown: it may hold a credential value."


def _unreadable(error: Exception) -> str:
    """The reason without the host's own path, which means nothing to the person reading it."""
    cause = error if isinstance(error, OSError) else error.__cause__
    if isinstance(cause, OSError) and cause.filename:
        return f"{os.path.basename(cause.filename)}: {cause.strerror}"
    return str(error)


@dataclass(frozen=True)
class RenderedProposal:
    blocks: list[DocumentBlock]
    data: dict
    #: False when a proposed revision cannot be shown, so nobody can approve what they see.
    complete: bool


class _Page:
    """The blocks of one document, in reading order."""

    def __init__(self):
        self.blocks: list[DocumentBlock] = []
        self.data: dict = {}

    def add(self, block_id, kind, tab, title, content, **options):
        self.blocks.append(DocumentBlock(id=block_id, kind=kind, title=title, data_key=block_id, tab=tab,
                                         required=True, **options))
        self.data[block_id] = content

    def target(self, name, outline: ProposalOutline, facts):
        described = next((item for item in outline.descriptions if item.target == name), None)
        self.add(f"target-{name}", BlockKind.FACTS, DocumentTab.OVERVIEW, name, {
            "description": (described.summary or described.description) if described else "",
            "items": facts,
        })

    def overview(self, outline: ProposalOutline):
        decisions = [item for item in map(_limitation, outline.limitations)
                     if item.importance == LimitationImportance.DECISION]
        if decisions:
            self.add("attention", BlockKind.POINTS, DocumentTab.OVERVIEW, "Check before approving", _dump(decisions))
        for described in filter(lambda item: item.components, outline.descriptions):
            self.add(f"components-{described.target}", BlockKind.TABLE, DocumentTab.OVERVIEW,
                     "Components" if len(outline.descriptions) == 1 else f"Components of {described.target}",
                     _components(outline, described), columns={
                "asset": "Component", "purpose": "What it is for and what is at risk", "checks": "Checks",
            })

    def limitations(self, outline: ProposalOutline):
        if outline.limitations:
            self.add("limitations", BlockKind.POINTS, DocumentTab.LIMITATIONS, "",
                     _dump(map(_limitation, outline.limitations)), count=len(outline.limitations))


class ProposalView:
    """Reads the revisions a proposal names; they are content-addressed, so this is what will be published."""

    def __init__(self, bundles: TargetBundleStore, *, describe_check: Callable[[str], str],
                 redact: Callable[[str], str]):
        self.bundles = bundles
        self.describe_check = describe_check
        self.redact = redact

    def render(self, proposal: OnboardingProposal) -> RenderedProposal:
        page, files, complete = _Page(), [], True
        for proposed in proposal.targets:
            facts = [_publication(proposed), *_check_counts(proposal, proposed.target)]
            try:
                facts += _spec_facts(TargetSpec.from_mapping(
                    self.bundles.revision_payload(proposed.target, proposed.revision)))
                files += self._files(proposed)
            except (*TARGET_FILE_ERRORS, BundleInvalid, SpecDeclarationInvalid) as error:
                logger.warning("proposed target %s cannot be shown: %s", proposed.target, self.redact(str(error)))
                page.add(f"unreadable-{proposed.target}", BlockKind.NOTICE, "", "The proposed files cannot be read",
                         Notice(
                             level=NoticeLevel.ERROR, reason=self.redact(_unreadable(error)),
                             next=f"Send a message to have DAST prepare {proposed.target} again.",
                         ).model_dump(mode="json"))
                complete = False
            page.target(proposed.target, proposal, facts)
        page.overview(proposal)
        self._add_checks(page, proposal)
        if files:
            page.add("files", BlockKind.FILES, DocumentTab.FILES, "", files, count=len(files))
        page.limitations(proposal)
        bindings = [
            {"target": target.target, "repository": target.binding.source_repo_key,
             "parameters": target.binding.parameter_snapshot}
            for target in proposal.targets if target.binding is not None
        ]
        if bindings:
            page.add("bindings", BlockKind.TABLE, DocumentTab.BINDING, "Launch settings of this project", bindings,
                     columns={"target": "Target", "repository": "Repository", "parameters": "Parameters"})
        return RenderedProposal(page.blocks, page.data, complete)

    def render_outline(self, outline: ProposalOutline) -> RenderedProposal:
        """The proposal as far as it is written: no files, launch settings or anything to approve."""
        page = _Page()
        for described in outline.descriptions:
            page.target(described.target, outline, [
                _fact("publication", "Publication", "Draft, not ready for approval"),
                *_check_counts(outline, described.target),
            ])
        page.overview(outline)
        self._add_checks(page, outline)
        page.limitations(outline)
        return RenderedProposal(page.blocks, page.data, complete=False)

    def _add_checks(self, page, outline):
        if outline.checks:
            page.add("checks", BlockKind.CHECKS, DocumentTab.CHECKS, "", self._checks(outline),
                     count=len(outline.checks), columns=_check_columns(outline))

    def _checks(self, proposal):
        titles = {skill: self.describe_check(skill) for skill in {check.skill for check in proposal.checks}}
        return [
            {**check.model_dump(mode="json", exclude={"configuration"}), "title": titles[check.skill],
             "category": "Required" if check.category == PlanSection.FLOOR else "Exploration",
             "configuration": {key: value for key, value in check.configuration.items()
                               if key not in {"id", "skill", "scope"}}}
            for check in proposal.checks
        ]

    def _files(self, proposed: ProposedTarget):
        after = self.bundles.revision_files(proposed.target, proposed.revision)
        before = (self.bundles.revision_files(proposed.target, proposed.replaces_revision)
                  if proposed.replaces_revision else {})
        for name in sorted({*after, *before}):
            old, new = before.get(name), after.get(name)
            change = (FileChange.ADDED if old is None else FileChange.REMOVED if new is None
                      else FileChange.UNCHANGED if old == new else FileChange.CHANGED)
            withheld = proposed.withheld_files is None or name in proposed.withheld_files
            yield {
                "target": proposed.target, "name": name, "change": change,
                "before": (None if old is None or change == FileChange.UNCHANGED
                           else WITHHELD if withheld else self.redact(old)),
                "after": None if new is None else self.redact(new),
            }


def _components(proposal, described):
    return [
        {**component.model_dump(mode="json"),
         "checks": sum((check.target, check.asset) == (described.target, component.asset) for check in proposal.checks)}
        for component in described.components
    ]


def _check_columns(proposal):
    explained = any(check.purpose for check in proposal.checks)
    return {
        "asset": "Component", **({"purpose": "What is checked and why"} if explained else {}),
        "title": "What it looks for", "category": "Group", "target": "Target", "id": "Check",
        "skill": "Method", "scope": "Scope", "configuration": "Parameters",
    }


def _limitation(item):
    return (ProposalLimitation(title=item, detail="", importance=LimitationImportance.NOTE)
            if isinstance(item, str) else item)


def _dump(items):
    return [item.model_dump(mode="json") for item in items]


def _fact(icon, title, value, detail=""):
    return {"icon": icon, "title": title, "value": value, "detail": detail}


def counted(number, noun):
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def publication_effect(proposed: ProposedTarget) -> str:
    return "New target" if proposed.replaces_revision is None else "Replaces the existing target"


def _publication(proposed):
    return _fact("publication", "Publication", publication_effect(proposed))


def _check_counts(proposal, target):
    checks = [check for check in proposal.checks if check.target == target]
    if checks:
        required = sum(check.category == PlanSection.FLOOR for check in checks)
        yield _fact("checks", "Checks", counted(len(checks), "check"),
                    f"{required} required, {len(checks) - required} exploration")


def _spec_facts(spec: TargetSpec):
    """The declarations that decide what a run touches, in the words of the specification."""
    tiers = spec.tier_names()
    if tiers:
        production = spec.controlled_write_tiers()
        yield _fact("stands", "Runs on", ", ".join(tiers),
                    f"Production: {', '.join(production)}" if production else "No production stand")
    autonomous = spec.autonomous_block()
    limit = spec.check_settings.max_per_run
    yield _fact("launch", "Launch", "Automatic and on request" if autonomous and autonomous.enabled else "On request",
                f"Up to {limit} checks per run" if limit else "")
    dependencies = spec.dependency_rows()
    if dependencies:
        by_policy = {policy: [str(row.target) for row in dependencies if row.on_unavailable is policy]
                     for policy in UnavailablePolicy}
        yield _fact("dependencies", "Depends on", ", ".join(str(row.target) for row in dependencies),
                    "; ".join(f"{policy.traits.effect} when it cannot bring back {', '.join(names)}"
                              for policy, names in by_policy.items() if names))
    silent = spec.check_settings.on_target_unavailable
    if silent.traits.holds_the_run:
        yield _fact("availability", "When the target stops answering", silent.traits.effect)
    accounts = spec.auth_accounts()
    if accounts:
        required = [account.ref for account in accounts if account.required]
        yield _fact("accounts", "Accounts", ", ".join(account.ref for account in accounts),
                    f"Required: {', '.join(required)}" if required else "None is required")
    if spec.exclude:
        yield _fact("exclusions", "Out of scope", counted(len(spec.exclude), "host"), ", ".join(spec.exclude))
