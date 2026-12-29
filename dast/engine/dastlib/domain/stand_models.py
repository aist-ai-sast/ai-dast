"""What a deployed stand is, and the policy that admits one.

Here rather than beside either reader because both the target registry (which builds candidates from
a spec's declared inventory) and stand selection (which ranks them) need these types; holding them in
either one makes the two modules depend on each other.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from dastlib.domain.domain_base import ArtifactModel, Flag, Text

#: The rank a stand that declares no priority takes. Ascending: a lower value wins a tie, so a stand
#: outranks the default only by declaring below 100.
DEFAULT_STAND_PRIORITY = 100

#: What a stand option says for a deployed version or deploy time it could not measure.
UNMEASURED = "unavailable"


class StandOption(ArtifactModel):
    """One row of the attended stand menu. `suggested` marks the one the menu proposes."""

    stand: Text = ""
    version: Text = UNMEASURED
    deployed_at: Text = UNMEASURED
    suggested: Flag = False

    @classmethod
    def of(cls, stand, *, version="", deployed_at=""):
        """A menu row, with an unmeasured fact stated as `UNMEASURED`."""
        return cls(stand=stand, version=version or UNMEASURED, deployed_at=deployed_at or UNMEASURED)


@dataclass(frozen=True, slots=True)
class StandCandidate:
    """One deployed stand and the commit it runs, per repository.

    `source_commits` carries that commit for every repository the stand answered for, and a reader
    asks it for one repository at a time through `commit_for`.
    """

    stand_id: str
    source_commits: dict[str, str] = field(default_factory=dict)
    labels: dict[str, str] = field(default_factory=dict)
    priority: int = DEFAULT_STAND_PRIORITY

    def __post_init__(self) -> None:
        object.__setattr__(self, "labels", dict(self.labels))
        object.__setattr__(self, "source_commits", dict(self.source_commits))

    def commit_for(self, repository_key: str) -> str:
        """The commit this stand runs for one repository, or empty when it reports none for that one."""
        return self.source_commits.get(repository_key, "")


@dataclass(frozen=True, slots=True)
class StandEligibilityPolicy:
    """The labels a stand must carry, and the values that bar it, before it is ranked at all."""

    required_labels: dict[str, str]
    denied_labels: dict[str, set[str]] = field(default_factory=dict)
    #: The one stand a request asked for; blank admits every stand the labels do.
    stand_id: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "required_labels", dict(self.required_labels))
        object.__setattr__(self, "denied_labels", {key: set(values) for key, values in self.denied_labels.items()})
