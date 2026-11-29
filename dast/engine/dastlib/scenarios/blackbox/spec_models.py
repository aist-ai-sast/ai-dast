"""The target-spec shape owned by the black-box scenario."""

from __future__ import annotations

from typing import Literal

from dastlib.registry.spec_models import DeployedProductTargetSpec


class BlackboxTargetSpec(DeployedProductTargetSpec):
    """A deployed product described by operator-supplied facts, with no source tree to read.

    It carries the pin and build fields anyway, because the difference from the source-driven scenario is the
    absence of `sources` rather than of a revision: a target can be pinned by a version endpoint and still have
    no repository this run may read.
    """

    scenario_type: Literal["blackbox"] | None = None
