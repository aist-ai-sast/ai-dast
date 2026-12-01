"""Typed intermediate and durable values for perimeter discovery."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class DiscoveryModel(BaseModel):
    model_config = ConfigDict(extra="allow")


class SourceUse(StrEnum):
    """Whether one perimeter discovery source contributed to the asset pool."""

    USED = "used"
    SKIPPED = "skipped"


class SourceOutcome(DiscoveryModel):
    source: str
    status: Literal[SourceUse.USED, SourceUse.SKIPPED]
    detail: str = ""


class SourceRecord(DiscoveryModel):
    sources: list[SourceOutcome] = Field(default_factory=list)
    skipped: list[str] = Field(default_factory=list)

    def skipped_reasons(self) -> list[str]:
        details = {row.source: row.detail for row in self.sources if row.status == SourceUse.SKIPPED}
        return [f"{name} ({details[name]})" if details.get(name) else name for name in self.skipped]


class FetchStatus(StrEnum):
    """What fetching the inventory came to, for one page and for the whole source."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"


class ConfluencePageRecord(DiscoveryModel):
    """One configured inventory page's fetch. A fetched page records what it yielded; a failed one, why."""

    id: str
    name: str
    status: FetchStatus
    extracted_domains: int
    version: int | str | None = None
    body_sha256: str | None = None
    headers_matched: tuple[str, ...] | None = None
    headers_unmatched: tuple[str, ...] | None = None
    error: str | None = None


class ConfluenceSource(DiscoveryModel):
    """`confluence-source.json`: the whole Confluence source's fetch, and each page's."""

    status: FetchStatus = FetchStatus.COMPLETE
    fetched_at: str
    pages: list[ConfluencePageRecord] = Field(default_factory=list)


class PageExtraction(DiscoveryModel):
    domains: tuple[str, ...] = ()
    matched: tuple[str, ...] = ()
    unmatched: tuple[str, ...] = ()
    available: tuple[str, ...] = ()

    @property
    def matched_note(self) -> str:
        return ("via " + ", ".join(self.matched)) if self.matched else ""

    @property
    def mismatch_note(self) -> str:
        if self.matched or not self.unmatched:
            return ""
        note = "no column named " + ", ".join(self.unmatched)
        return note + ("; page has " + ", ".join(self.available) if self.available else "")
