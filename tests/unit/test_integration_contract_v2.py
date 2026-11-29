import json

import pytest
from dastlib.integration_contract import (
    ContractErrorCode,
    DastContractError,
    DastParameterSnapshot,
    DastStartCommand,
    DastTrigger,
)

SHA = "a" * 40


def _wire(**overrides):
    payload = {
        "contract_version": "2.0",
        "idempotency_key": "launch-123",
        "correlation_id": "pipeline-123",
        "target_id": "acme-backend",
        "capability_revision": "sha256:" + "b" * 64,
        "trigger": {"repository_key": "acme-backend", "type": "GIT_HASH", "ref": SHA},
        "parameters": {"depth": "light"},
    }
    payload.update(overrides)
    return payload


def test_start_command_round_trips_through_explicit_wire_adapter():
    command = DastStartCommand.from_wire(_wire())

    assert command.trigger == DastTrigger(repository_key="acme-backend", type="GIT_HASH", ref=SHA)
    assert command.to_wire() == _wire()
    assert json.loads(command.canonical_body()) == _wire()


def test_start_command_rejects_contract_drift():
    refusals = [
        (_wire(contract_version="2.1"), ContractErrorCode.UNSUPPORTED_CONTRACT),
        (
            _wire(trigger={"repository_key": "acme-backend", "type": "GIT_HASH", "ref": "abc"}),
            ContractErrorCode.INVALID_REQUEST,
        ),
        (
            _wire(trigger={"repository_key": "acme-backend", "type": "GIT_HASH", "ref": SHA, "extra": True}),
            ContractErrorCode.INVALID_REQUEST,
        ),
        (
            _wire(trigger={"repository_key": "acme-backend", "type": "FILE_HASH", "ref": SHA}),
            ContractErrorCode.UNSUPPORTED_TRIGGER_TYPE,
        ),
        (_wire(extra=True), ContractErrorCode.INVALID_REQUEST),
        (_wire(capability_revision="latest"), ContractErrorCode.INVALID_REQUEST),
    ]
    for payload, error_code in refusals:
        with pytest.raises(DastContractError) as exc:
            DastStartCommand.from_wire(payload)
        assert exc.value.code == error_code, payload


def test_start_command_rejects_whitespace_inside_hex_values():
    for separator in (" ", "\t", "\n"):
        malformed_commit = "a" * 19 + separator + "a" * 20
        malformed_digest = "b" * 31 + separator + "b" * 32

        with pytest.raises(DastContractError):
            DastStartCommand.from_wire(
                _wire(
                    trigger={"repository_key": "acme-backend", "type": "GIT_HASH", "ref": malformed_commit},
                    capability_revision="sha256:" + malformed_digest,
                )
            )


def test_parameter_snapshot_is_defensively_copied_and_requires_full_object():
    values = {"depth": "light", "nested": {"enabled": True}}
    snapshot = DastParameterSnapshot(
        schema_revision="sha256:" + "c" * 64,
        schema_digest="sha256:" + "d" * 64,
        values=values,
    )
    values["nested"]["enabled"] = False

    assert snapshot.to_snapshot()["values"]["nested"]["enabled"] is True


def test_start_command_accepts_an_omitted_or_null_trigger():
    """Whether a target owes a trigger is a capability question this layer cannot answer without one
    loaded, so the wire adapter accepts either shape and leaves the decision to admission."""
    omitted = _wire()
    del omitted["trigger"]
    explicit_null = _wire(trigger=None)

    for payload in (omitted, explicit_null):
        command = DastStartCommand.from_wire(payload)
        assert command.trigger is None
        assert command.to_wire()["trigger"] is None
        assert json.loads(command.canonical_body())["trigger"] is None


def test_branch_trigger_preserves_original_ref_without_accepting_a_commit_from_aist():
    wire = _wire(trigger={"repository_key": "acme-backend", "type": "GIT_BRANCH", "ref": "release/2026.07"})

    command = DastStartCommand.from_wire(wire)

    assert command.trigger.ref == "release/2026.07"
    assert command.to_wire()["trigger"] == wire["trigger"]
