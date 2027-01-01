"""What a run prepared: the resources it stood up or reused, and the values its checks are given."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Iterator
from typing import Annotated, Any

from pydantic import BeforeValidator, ConfigDict, Field
from pydantic.json_schema import SkipJsonSchema

from dastlib.domain.domain_base import ArtifactModel, Bullets, EvidenceSeqs, Flag, Mapping, Rows, Text
from dastlib.domain.resource_vocabulary import ResourceKind as ResourceKind, ResourceStatus as ResourceStatus
from dastlib.domain.target_context_models import DependencyReference, EnvRules


class ResourceState(ArtifactModel):
    """One resource as any job of the run needs to know it."""

    # Offered to the author only, as `RunbookArtifact.problems_when_prepared` asks it of a finished preparation:
    # stated in the schema, a missing reason is corrected at once and spends no refusal.
    model_config = ConfigDict(json_schema_extra={
        "if": {"properties": {"status": {"const": ResourceStatus.UNAVAILABLE.value}}, "required": ["status"]},
        "then": {"properties": {"detail": {"type": "string", "minLength": 1}}, "required": ["detail"]},
    })

    resource: str = Field(
        min_length=1,
        description="The one key every phase names this resource by. An account's is its exact ref from the packet, "
        "a dependency's is the exact `target` of its `depends_on` entry; any other resource gets a "
        "short stable name.",
    )
    kind: ResourceKind
    status: ResourceStatus = Field(
        description="ready: usable as intended. degraded: usable with the limits `detail` states. "
        "unavailable: absent or could not be prepared, for the reason `detail` states.",
    )
    resource_id: Text = Field(
        default="", description="What tells this one resource from every other of its kind, copied exactly and alone: "
        "the id the product gave an account or an object, the full path of a file, the container or process id of a "
        "service this run started. The closer removes a created "
        "resource by it. Required for a resource this run created, and for one it found existing even when that one is "
        "unavailable. Blank for a service found already running: its `address` is enough.",
    )
    address: Text = Field(
        default="", description="The one URL a client reaches it at now, with its port: "
        "`https://127.0.0.1:7001`. Blank for an account, a file or an application package.",
    )
    detail: Text = Field(default="", description="What was observed, and why it is not ready when it is not.")
    details: Mapping = Field(
        default={}, description="What a check needs to use it, by short keys: its name in the product, its owner, "
        "the credential ref that signs in to it, its version, the routes it serves as paths. A credential is given by "
        "its ref alone.",
    )
    created_this_run: bool = Field(default=False, description="True only for a resource this run itself created.")
    evidence_seqs: EvidenceSeqs = []

    @property
    def usable(self) -> bool:
        return self.status != ResourceStatus.UNAVAILABLE


class PreparedResource(ResourceState):
    """One resource with what the host needs to tell that it serves and the closer needs to remove it."""

    alive_command: Text = Field(
        default="", description="Required of a dependency not marked `optional`: one shell command that exits 0 while "
        "it serves and non-zero once it does not. The host runs it when a `completed` answer names the dependency "
        "usable, and before later jobs. It reads only, ends by itself and holds no credential value.",
    )
    ownership_marker: Text = Field(
        default="", description="The run's marker on a resource this run created, which has to have one.",
    )
    cleanup_runbook: Text = Field(
        default="", description="Required of a resource this run created: the path of the existing reviewed Markdown "
        "document by which it is removed. That is a document your packet lists, the one a dependency was set up by "
        "included, or another below the same target or shared-runbook directory. The path alone.",
    )

    #: The key a later resource took over from this one. The host writes it, so no author is offered it.
    replaced_by: SkipJsonSchema[Text] = ""
    #: Set while a resource its preparation answered for does not serve. The host writes it, and a later answer about
    #: the resource settles it.
    stopped: SkipJsonSchema[Flag] = False

    def for_checks(self) -> ResourceState:
        """This resource as a check sees it, without the host's and the closer's fields."""
        return ResourceState.model_validate(self.model_dump(mode="json", include=set(ResourceState.model_fields)))

    def fell(self) -> PreparedResource:
        """This resource as the host found it: prepared, and serving no more."""
        return self.model_copy(update={
            "status": ResourceStatus.UNAVAILABLE, "stopped": True,
            "detail": f"It stopped serving after it was prepared. Before that: {self.detail}"})

    def returned(self) -> PreparedResource:
        """This resource serving again without a job that repaired it."""
        return self.model_copy(update={
            "status": ResourceStatus.READY, "stopped": False, "detail": f"It serves again. Before that: {self.detail}"})

    @property
    def never_existed(self) -> bool:
        """Looked for or attempted, and nothing by that key was ever observed."""
        return not (self.usable or self.created_this_run or self.resource_id or self.address)

    def is_the_one_in(self, update: PreparedResource) -> bool:
        """Whether a later record under this key describes this resource rather than another one.

        Two ids decide it. A record without an id says nothing against the one already held. An id given for
        a resource held without one completes it only when both agree on who created it: otherwise an object
        the run merely found would inherit the ownership of one it made, and the closer would remove it.
        """
        if self.resource_id and update.resource_id:
            return self.resource_id == update.resource_id
        return not update.resource_id or self.created_this_run == update.created_this_run

    def updated_by(self, update: PreparedResource) -> PreparedResource:
        """A later record of this same resource, with the ownership this one settled.

        An observed resource keeps who created it: a later job may neither claim it nor disown it. A creation
        that never yielded an id is only an attempt, so a job that finds nothing there may say so. Being
        replaced is the host's to say, so a report of the same resource leaves that as it was.
        """
        update = update.model_copy(update={"replaced_by": self.replaced_by, "stopped": False})
        nothing_came_of_it = self.created_this_run and not self.resource_id and update.never_existed
        if self.never_existed or nothing_came_of_it:
            return update
        return update.model_copy(update={
            "resource_id": self.resource_id or update.resource_id,
            "created_this_run": self.created_this_run,
            "ownership_marker": self.ownership_marker or update.ownership_marker,
            # The procedure proves nothing about ownership, so a corrected path replaces a wrong one.
            "cleanup_runbook": update.cleanup_runbook or self.cleanup_runbook,
            "alive_command": update.alive_command or self.alive_command,
            "address": update.address or self.address,
        })


def _named_values(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(key): _as_text(entry) for key, entry in value.items()}


def _as_text(value: Any) -> str:
    """A recorded value as text: a string as itself, a structure as JSON."""
    if value is None:
        return ""
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True)


class RunbookArtifact(ArtifactModel):
    """The run's one record of its preparation, merged from every job that prepared something."""

    resources: Rows[PreparedResource] = Field(
        default=[], description="Every account, dependency and object this job prepared, reused or found unavailable, "
        "one row each.",
    )
    values: Annotated[dict[str, str], BeforeValidator(_named_values)] = Field(
        default={}, description="Named values a check binds as an argument and no resource row holds, such as the path "
        "of a built artifact. The key is the argument name. Never a credential value.",
    )
    spec_edits: Bullets = Field(default=[], description="Corrections the target spec needs, one sentence each.")
    notes: Bullets = Field(
        default=[], description="Facts for later phases that belong to no resource. A preparation that needed nothing "
        "says here what it inspected and why.",
    )

    def of_kind(self, *kinds: ResourceKind) -> tuple[PreparedResource, ...]:
        return tuple(row for row in self.resources if row.kind in kinds)

    def in_use(self) -> tuple[PreparedResource, ...]:
        """The resources a job may work with; a replaced one is kept only for the closer."""
        return tuple(row for row in self.resources if not row.replaced_by)

    def created(self) -> tuple[PreparedResource, ...]:
        """The resources this run owns."""
        return tuple(row for row in self.resources if row.created_this_run)

    def removable(self, env_rules: str) -> tuple[PreparedResource, ...]:
        """The resources a closer working under `env_rules` settles: only `full` permits a removal."""
        return self.created() if env_rules == EnvRules.FULL else ()

    def repeated_resources(self) -> tuple[str, ...]:
        seen, repeated = set(), []
        for row in self.resources:
            (repeated.append if row.resource in seen else seen.add)(row.resource)
        return tuple(dict.fromkeys(repeated))

    def problems_when_prepared(
        self, *, env_rules: str, dependencies: Iterable[DependencyReference],
        is_cleanup_document: Callable[[str], bool],
    ) -> tuple[str, ...]:
        """Everything a finished preparation still owes, so the one correction a session is given answers all of it.

        The caller supplies the facts of the run: its rules, the dependencies the preparation answers for, and
        whether a path names a reviewed document the closer can open.
        """
        problems = []
        if not (self.resources or self.values or self.notes):
            problems.append("an empty preparation must state in `notes` what was inspected and why nothing was needed")
        recorded = {row.resource for row in self.of_kind(ResourceKind.DEPENDENCY)}
        dependencies = tuple(dependencies)
        required = {row.target for row in dependencies if not row.optional}
        problems.extend(
            f"dependency {name!r} needs a resource row of kind dependency under that exact key"
            for name in dict.fromkeys(row.target for row in dependencies) if name not in recorded
        )
        problems.extend(
            f"dependency {row.resource!r}: alive_command must state how the host can tell that it serves"
            for row in self.of_kind(ResourceKind.DEPENDENCY)
            if row.resource in required and not row.alive_command.strip()
        )
        problems.extend(
            f"resource {row.resource!r}: detail must state why it is unavailable"
            for row in self.resources if not row.usable and not row.detail.strip()
        )
        for row in self.removable(env_rules):
            # A replaced one is as complete as its own job left it, and no later job can complete it.
            if not row.replaced_by:
                problems.extend(_missing_for_removal(row, is_cleanup_document))
        return tuple(problems)

    def with_resource(self, resource: PreparedResource) -> RunbookArtifact:
        """This record with the host's own state of one resource it holds."""
        return self.model_copy(update={
            "resources": [resource if row.resource == resource.resource else row for row in self.resources]})

    def merged_with(self, update: RunbookArtifact) -> RunbookArtifact:
        """This record with a later job's delta applied; no resource the run created ever leaves it."""
        rows = {row.resource: row for row in self.resources}
        for row in update.resources:
            _record(rows, row.model_copy(update={"replaced_by": "", "stopped": False}))
        return RunbookArtifact(
            resources=list(rows.values()),
            values={**self.values, **update.values},
            spec_edits=_joined(self.spec_edits, update.spec_edits),
            notes=_joined(self.notes, update.notes),
        )


def _missing_for_removal(row: PreparedResource, is_cleanup_document: Callable[[str], bool]) -> Iterator[str]:
    """What the closer would lack to prove ownership of a resource this run created and remove it."""
    named = f"resource {row.resource!r}"
    if not row.resource_id:
        yield f"{named}: resource_id must name the exact created resource"
    if not row.ownership_marker:
        yield f"{named}: ownership_marker must establish this run's ownership"
    if not is_cleanup_document(row.cleanup_runbook):
        yield (
            f"{named}: cleanup_runbook is {row.cleanup_runbook!r} and must be the exact path of an existing "
            "reviewed .md document inside this run's pinned target bundle, repository target root or shared runbooks; "
            "use its supplied document path without prose, commands or heading suffix"
        )


def _record(rows: dict[str, PreparedResource], update: PreparedResource) -> None:
    """Put `update` under its key, keeping a different resource that held the key under one of its own.

    A key names what the checks use now, so a replacement account takes the ref of the unusable one, and
    both stay on record for the closer.
    """
    key = update.resource
    held = rows.get(key)
    if held is None or held.never_existed:
        rows[key] = update
        return
    if held.is_the_one_in(update):
        rows[key] = held.updated_by(update)
        return
    returned = next(
        (row for row in rows.values() if row.replaced_by == key and row.resource_id == update.resource_id), None,
    )
    if returned is not None:
        del rows[returned.resource]
    retired = _free_key(rows, f"{key} (replaced: {held.resource_id or 'no id'})")
    rows[retired] = held.model_copy(update={"resource": retired, "replaced_by": key})
    if returned is not None:
        update = returned.model_copy(update={"replaced_by": ""}).updated_by(update)
    rows[key] = update


def _free_key(rows, wanted: str) -> str:
    key, number = wanted, 2
    while key in rows:
        key, number = f"{wanted} #{number}", number + 1
    return key


def _joined(*groups: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(entry for group in groups for entry in group if entry))
