"""Typed intermediate and durable values for perimeter discovery."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class DiscoveryModel(BaseModel):
    model_config = ConfigDict(extra="allow")


class SourceOutcome(DiscoveryModel):
    source: str
    status: Literal["used", "skipped"]
    detail: str = ""


class SourceRecord(DiscoveryModel):
    sources: list[SourceOutcome] = Field(default_factory=list)
    skipped: list[str] = Field(default_factory=list)

    def skipped_reasons(self) -> list[str]:
        details = {row.source: row.detail for row in self.sources if row.status == "skipped"}
        return [f"{name} ({details[name]})" if details.get(name) else name for name in self.skipped]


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
