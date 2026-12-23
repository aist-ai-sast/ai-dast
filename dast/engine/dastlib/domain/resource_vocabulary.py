"""The words a prepared resource is described with, shared by its model and the reader of older records."""

from enum import StrEnum


class ResourceKind(StrEnum):
    """What a prepared resource is to the run. What it is to the product belongs in `details`."""

    ACCOUNT = "account"
    DEPENDENCY = "dependency"
    OBJECT = "object"


class ResourceStatus(StrEnum):
    """Whether a check can rely on a prepared resource."""

    READY = "ready"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"
