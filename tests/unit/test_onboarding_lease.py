"""Slow engine preparation must not lose its lease before the model starts."""

import threading

import pytest
from dastlib.onboarding.lease import maintained_authority


def test_authority_is_renewed_during_blocking_preparation_and_loss_reaches_the_owner():
    renewed = threading.Event()
    revoked = threading.Event()
    detected = threading.Event()

    def refresh():
        if revoked.is_set():
            detected.set()
            raise RuntimeError("task cancelled")
        renewed.set()

    with maintained_authority(refresh, interval=0.01) as guard:
        renewed.clear()
        assert renewed.wait(2)
        revoked.set()
        assert detected.wait(2)
        with pytest.raises(RuntimeError, match="task cancelled"):
            guard()
