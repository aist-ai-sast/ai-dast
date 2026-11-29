"""What a production-access measurement can say, shared by the stage that takes it and the gate that reads it.

Here rather than in either module because both sides read it: `run.prod_access` writes the status and
`workflow.facts` decides the gate from it, and holding the words in the producer made the two import each
other.
"""

from __future__ import annotations

#: Production authenticated with a credential this run holds.
AVAILABLE = "available"
#: A DEFINITIVE negative — no production tier, no key for it, or production rejecting the credential.
#: The only measurement that raises the prod-cross-validation gate.
UNAVAILABLE = "unavailable"
#: Nothing was proved about the credential: an unreadable store, a transport fault, a request the probe
#: cannot form. The prod-validation jobs then record their own per-finding verdict, because a fault of
#: ours must not end a run that already has findings.
UNKNOWN = "unknown"
#: Not a measurement: no finding owed a production verdict when it was taken.
NOT_REQUIRED = "not-required"

#: The statuses that prove production reachable for the work a run owes.
PROVEN_REACHABLE = (AVAILABLE,)
