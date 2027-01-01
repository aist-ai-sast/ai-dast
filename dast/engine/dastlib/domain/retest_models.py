"""What a re-test is asked about, and what it answers."""

from __future__ import annotations

from pydantic import Field

from dastlib.domain.check_result_models import VerdictStatus
from dastlib.domain.domain_base import ArtifactModel, Rows, Text, Texts


class RetestSubject(ArtifactModel):
    """One finding a re-test run is asked about. What it is and where it was found, this engine has on record."""

    #: `unique_id_from_tool` in the export; the answer carries it back.
    finding_id: Text = Field(default="", description="the id the finding was exported under")
    addresses: Texts = Field(default=[], description="where to check it; without them, where it was found")
    #: What the requester says of the fix: where it is, what to leave out. An address it names may be tested.
    note: Text = Field(default="", description="what is known about the fix, and any place not to test")

    @classmethod
    def requested(cls, rows) -> tuple[RetestSubject, ...]:
        """The findings a request names, or `ValueError`: a row the lenient model would blank is refused."""
        if not isinstance(rows, list) or not rows:
            raise ValueError("a re-test names its findings as a non-empty JSON list")
        for row in rows:
            unknown = not isinstance(row, dict) or set(row) - set(cls.model_fields)
            if unknown or not isinstance(row.get("finding_id"), str) or not row["finding_id"].strip():
                raise ValueError(f"each finding needs a finding_id and only {', '.join(sorted(cls.model_fields))}")
            addresses = row.get("addresses", [])
            if not isinstance(addresses, list) or not all(
                    isinstance(address, str) and address.strip() for address in addresses):
                raise ValueError("a finding's `addresses` are a list of addresses")
        return tuple(cls.model_validate(row) for row in rows)


class LaunchedRetestSubject(RetestSubject):
    """A subject as its run was launched, with the place admission settled for it."""

    #: Where its asset is served, when that is on another environment than the one the run prepares.
    elsewhere: Text = ""

    @property
    def asked(self) -> RetestSubject:
        """What the requester sent."""
        return RetestSubject(**self.model_dump(exclude={"elsewhere"}))


class AddressAnswer(ArtifactModel):
    """What a re-test says about one address of the finding."""

    address: Text = ""
    #: As `RetestAnswer.status`.
    status: Text = ""


class RetestAnswer(ArtifactModel):
    """What the run says about one finding it was asked about, as its report carries it in `retests`."""

    finding_id: Text = Field(default="", description="The id the caller asked about.")
    addresses: Rows[AddressAnswer] = Field(
        default=[], description="Each `address` it was checked at, with the `status` seen there.")
    #: What `FindingDisplayStatus.of` returns: a display status, or the verdict's own status where it has none.
    status: Text = Field(default="", description="What became of the finding as a whole.")
    reasoning: Text = Field(default="", description="What was tested and seen, as Markdown for the finding's reader.")
    fixed_part: Text = Field(default="", description="What a partial fix closed; blank for any other answer.")

    @property
    def answered(self) -> bool:
        """Whether a check looked at the finding, whatever it found."""
        return self.status not in ("", VerdictStatus.NOT_TESTED)
