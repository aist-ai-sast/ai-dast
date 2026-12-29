"""What a re-test is asked about, and what it answers."""

from __future__ import annotations

from dastlib.domain.check_result_models import VerdictStatus
from dastlib.domain.domain_base import ArtifactModel, Flag, Mapping, Text


class RetestSubject(ArtifactModel):
    """One finding a re-test run is asked about."""

    #: The id this engine exported the finding under (`unique_id_from_tool`); its answer carries it back.
    finding_id: Text = ""
    #: The run that reported it; blank takes the latest one.
    source_run: Text = ""
    #: Where to re-test it; blank keeps the address it was found at.
    address: Text = ""
    #: What the requester knows about the fix: context for the check, never authority.
    note: Text = ""
    #: The finding as it was exported, for one this host's run history does not hold.
    finding: Mapping = {}

    @property
    def title(self) -> str:
        return str(self.finding.get("title") or "")

    @property
    def found_at(self) -> str:
        """The first address the requester's finding names, or blank when it names none.

        A report this host stored lists its endpoints in parts; its verdict holds the address.
        """
        return next((address for address in self.finding.get("endpoints") or () if isinstance(address, str)), "")

    @classmethod
    def requested(cls, rows) -> tuple[RetestSubject, ...]:
        """The findings a request names, or `ValueError`: a row the lenient model would blank is refused."""
        if not isinstance(rows, list) or not rows:
            raise ValueError("a re-test names its findings as a non-empty JSON list")
        for row in rows:
            unknown = not isinstance(row, dict) or set(row) - set(cls.model_fields)
            if unknown or not isinstance(row.get("finding_id"), str) or not row["finding_id"].strip():
                raise ValueError(f"each finding needs a finding_id and only {', '.join(sorted(cls.model_fields))}")
            finding = row.get("finding", {})
            if not isinstance(finding, dict):
                raise ValueError("`finding` must be the exported finding object")
            endpoints = finding.get("endpoints", [])
            if not isinstance(finding.get("title", ""), str) or not isinstance(endpoints, list) or not all(
                    isinstance(address, str) for address in endpoints):
                raise ValueError("a finding's `title` is text and its `endpoints` are a list of addresses")
        return tuple(cls.model_validate(row) for row in rows)


class RetestAnswer(ArtifactModel):
    """What the run says about one finding it was asked about, as its report carries it in `retests`."""

    finding_id: Text = ""
    #: Where it was re-tested.
    address: Text = ""
    #: Where it was found.
    found_at: Text = ""
    #: Whether it was found on production and re-tested elsewhere, so production is still unanswered.
    awaits_production: Flag = False
    #: What `FindingDisplayStatus.of` returns: a display status, or the verdict's own status where it has none.
    status: Text = ""
    reasoning: Text = ""
    fixed_part: Text = ""

    @property
    def answered(self) -> bool:
        """Whether a check looked at the finding, whatever it found."""
        return self.status not in ("", VerdictStatus.NOT_TESTED)
