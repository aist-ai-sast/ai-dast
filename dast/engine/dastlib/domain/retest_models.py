"""What a re-test is asked about."""

from __future__ import annotations

from dastlib.domain.domain_base import ArtifactModel, Mapping, Text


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
        """The first address the requester's finding names, or blank when it names none."""
        return str(next(iter(self.finding.get("endpoints") or ()), ""))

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
