"""The target-spec shape owned by the source-driven scenario."""

from __future__ import annotations

from typing import Literal

from dastlib.registry.spec_models import DeployedProductTargetSpec, SourceEntry


class SourceDrivenTargetSpec(DeployedProductTargetSpec):
    """A product with source: the repositories a run pins, reads and diffs.

    `sources` is what distinguishes this scenario's spec from the black-box one, and it is required rather than
    defaulted: every phase this scenario adds — the pin, the change analysis, the white-box tracing — reads it,
    so a spec without it selects a scenario that cannot perform its own additions.
    """

    scenario_type: Literal["source-driven"] | None = None
    sources: list[SourceEntry]
