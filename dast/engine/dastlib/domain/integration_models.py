"""What the organisation declares about how integrators read this engine."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class IntegrationPolicy(BaseModel):
    """The cadence this side asks a queue consumer to keep.

    Published in the queue descriptor as `client_hints.poll_interval_seconds`, so the organisation
    changes how often every consumer reads by editing `org.yaml` rather than by any consumer being
    rebuilt. The floor stops a declared zero from asking for an unbounded read rate.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    queue_poll_interval_seconds: int = Field(default=60, ge=1, le=3600)
