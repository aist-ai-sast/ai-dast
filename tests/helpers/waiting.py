"""Waiting for another process or thread to reach a state."""

import time


#: Generous rather than tight: the suite runs distributed over every core, each worker starting processes of its
#: own, so a bound that holds in a quiet serial run turns into an intermittent failure under load.
def wait_until(predicate, what, seconds=30):
    """Poll until `predicate` holds and answer what it gave; fail naming `what` rather than on a later assertion."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.05)
    raise AssertionError(f"not within {seconds}s: {what}")
