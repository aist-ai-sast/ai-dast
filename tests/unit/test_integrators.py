import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from dastlib.gateway import integrators as integrators_mod
from dastlib.store import db_schema


@pytest.fixture
def access_database(tmp_path):
    connection = sqlite3.connect(tmp_path / "access.db")
    db_schema.apply_schema(connection, project_root=str(Path(__file__).resolve().parents[2]))
    yield connection
    connection.close()


def _ensure_onboarding_integrator(connection, name="aist", targets=("existing",)):
    return integrators_mod.ensure(
        connection, name=name, cidrs=["127.0.0.1/32"], targets=targets,
        policy=integrators_mod.merge_policy({"connection": {"mode": "direct"},
                                           "stand_confirmation": {"mode": "authorized"}}),
        expires_at=None, now="2026-11-27T10:00:00Z", capabilities=["targets:onboard"],
    )


def _publish_grant(connection, owner, target="created"):
    integrators_mod.grant_published_target(
        connection, integrator_id=owner["id"], target=target,
        publication_id="publication-one", now="2026-11-27T10:01:00Z",
    )


def test_published_access_survives_redeployment_restart_and_token_rotation(access_database):
    owner, _token, _changed = _ensure_onboarding_integrator(access_database)
    _publish_grant(access_database, owner)
    _publish_grant(access_database, owner)
    reconciled, token, changed = _ensure_onboarding_integrator(access_database)
    assert changed is False and token is None
    assert reconciled["allowed_targets"] == ["existing", "created"]
    assert reconciled["configured_targets"] == ["existing"]
    public_id, secret = integrators_mod.rotate(access_database, owner["token_public_id"], now="2026-11-27T10:02:00Z")
    database = access_database.execute("PRAGMA database_list").fetchone()[2]
    with sqlite3.connect(database) as restarted:
        authorized, refusal = integrators_mod.resolve_authorized_integrator(
            restarted, public_id=public_id, secret=secret, client_ip="127.0.0.1", target="created",
            now="2026-11-27T10:03:00Z",
        )
        assert refusal is None and authorized["id"] == owner["id"]
        assert restarted.execute("SELECT COUNT(*) FROM integrator_target_access").fetchone()[0] == 1


def test_explicit_revocation_wins_over_redeployment_and_late_publication_retry(access_database):
    owner, _token, _changed = _ensure_onboarding_integrator(access_database)
    _publish_grant(access_database, owner)
    integrators_mod.update(access_database, owner["token_public_id"], targets=[], now="2026-11-27T10:02:00Z")
    reconciled, _token, _changed = _ensure_onboarding_integrator(access_database)
    assert reconciled["allowed_targets"] == []
    for target in ("existing", "created"):
        with pytest.raises(ValueError, match="explicitly revoked"):
            _publish_grant(access_database, owner, target)
    integrators_mod.update(access_database, owner["token_public_id"], targets=["created"], now="2026-11-27T10:03:00Z")
    restored, _token, _changed = _ensure_onboarding_integrator(access_database)
    assert restored["allowed_targets"] == ["created"]


def test_editing_other_integrator_properties_does_not_promote_dynamic_grants_into_config(access_database):
    owner, _token, _changed = _ensure_onboarding_integrator(access_database)
    _publish_grant(access_database, owner)
    integrators_mod.update(access_database, owner["token_public_id"], cidrs=["10.0.0.0/8"], now="2026-11-27T10:02:00Z")
    updated = integrators_mod.get_by_public_id(access_database, owner["token_public_id"])
    assert updated["configured_targets"] == ["existing"]
    assert updated["allowed_targets"] == ["existing", "created"]


def test_published_access_belongs_to_one_integrator_and_requires_live_authorization(access_database):
    owner, _token, _changed = _ensure_onboarding_integrator(access_database)
    other, _token, _changed = _ensure_onboarding_integrator(access_database, name="other")
    _publish_grant(access_database, owner)
    assert not integrators_mod.target_allowed(
        integrators_mod.get_by_public_id(access_database, other["token_public_id"]), "created",
    )
    integrators_mod.update(access_database, owner["token_public_id"], capabilities=[], now="2026-11-27T10:02:00Z")
    with pytest.raises(ValueError, match="not authorized"):
        _publish_grant(access_database, owner, "another")
    integrators_mod.revoke(access_database, other["token_public_id"], now="2026-11-27T10:02:00Z")
    with pytest.raises(ValueError, match="not authorized"):
        _publish_grant(access_database, other)


def test_failed_operator_edit_rolls_back_target_revocation(access_database):
    owner, _token, _changed = _ensure_onboarding_integrator(access_database)
    _publish_grant(access_database, owner)
    with pytest.raises(ValueError, match="capabilities"):
        integrators_mod.update(
            access_database, owner["token_public_id"], targets=[], capabilities=["unknown"],
            now="2026-11-27T10:02:00Z",
        )
    assert integrators_mod.get_by_public_id(access_database, owner["token_public_id"])["allowed_targets"] == [
        "existing", "created",
    ]


def test_deployment_can_initialize_an_empty_integrator_without_rotating_it_on_retry(access_database, tmp_path):
    root = Path(__file__).resolve().parents[2]
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(yaml.safe_dump({"autonomous_policy": {
        "connection": {"mode": "direct"}, "stand_confirmation": {"mode": "authorized"},
    }}))
    credential_file = tmp_path / "credential.json"
    command = [
        sys.executable, str(root / "deployment/gateway/deployment_admin.py"), "ensure-integrator",
        "--database", access_database.execute("PRAGMA database_list").fetchone()[2],
        "--name", "empty", "--cidr", "127.0.0.1/32", "--policy", str(policy_file),
        "--credential-file", str(credential_file), "--capability", "targets:onboard",
    ]
    first = subprocess.run(command, check=True, capture_output=True, text=True)
    credentials = credential_file.read_bytes()
    second = subprocess.run(command, check=True, capture_output=True, text=True)
    assert json.loads(first.stdout)["changed"] is True
    assert json.loads(second.stdout)["changed"] is False
    assert credential_file.read_bytes() == credentials
    assert integrators_mod.get_by_name(access_database, "empty")["allowed_targets"] == []


def test_a_run_may_assume_only_the_answers_that_cost_it_coverage():
    """Which answers a run may give itself, and what each of them says. The values are asserted, not only the
    fields: `sqlmap.allow` flipped to `True` in `DEFAULT_POLICY` would let every stale registration's run run
    sqlmap nobody authorised, and a field-only assertion stays green through that."""
    policy, assumed = integrators_mod.policy_for_run({})

    assert assumed == [
        ["aws_asset_source", "on_unavailable"],
        ["aws_session", "on_unavailable"],
        ["connection", "on_failure"],
        ["prod_validation", "on_unavailable"],
        ["source_pin", "on_failure"],
        ["source_remote_auth", "on_failure"],
        ["sqlmap", "allow"],
        ["sqlmap", "profile"],
    ]
    assert [policy[key][field] for key, field in assumed] == [
        "skip-source",
        "fail",
        "abort",
        "abort",
        "abort",
        "abort",
        False,
        "non-destructive",
    ]
    # The two left out grant proceeding on the target and drop the network protection, so they stay out
    # of the run's policy and no step may pick a value for them.
    assert "mode" not in policy["connection"]
    assert "stand_confirmation" not in policy


def test_a_malformed_stored_block_is_left_unanswerable_rather_than_filled():
    """Filling around a block that is not a mapping would turn a malformed registration into permission."""
    policy, assumed = integrators_mod.policy_for_run({"aws_asset_source": "fail"})

    assert policy["aws_asset_source"] == "fail"
    assert ["aws_asset_source", "on_unavailable"] not in assumed


def test_every_policy_field_is_classified_as_assumable_or_not():
    """The two sets partition the schema, so a field added later is classified by somebody rather than by
    absence — which is what decides whether a run may answer it when a registration predates it."""
    declared = {(key, field) for key, fields in integrators_mod.POLICY_SCHEMA.items() for field in fields}

    assert declared == integrators_mod.ASSUMABLE_FIELDS | integrators_mod.NON_ASSUMABLE_FIELDS
    assert not integrators_mod.ASSUMABLE_FIELDS & integrators_mod.NON_ASSUMABLE_FIELDS


def test_a_registered_answer_is_never_replaced_by_an_assumed_one():
    """The integrator's own answer wins, including when it is the stricter one: assuming over a registered
    `fail` would turn an integrator's refusal into a degrade nobody asked for."""
    stored = {"aws_asset_source": {"on_unavailable": "fail"}}

    policy, assumed = integrators_mod.policy_for_run(stored)

    assert policy["aws_asset_source"] == {"on_unavailable": "fail"}
    assert ["aws_asset_source", "on_unavailable"] not in assumed


def test_minted_public_id_survives_the_command_line_that_carries_it():
    """The public id is an argparse positional in four `integrator` subcommands, so a leading `-` makes the
    command exit 2 with "the following arguments are required" — on `revoke`, that means an operator is told
    an argument is missing while the credential they are invalidating stays valid.

    Asserted over many mints rather than one: the defect this pins appeared in roughly one id in sixty-four,
    so a single-example test passed sixty-three times out of sixty-four and the failure read as a flaky test
    for weeks (register `A68`, `A35`).

    This pins the id's shape. That a real `integrator` command accepts it is pinned separately, by
    `test_integrator_runtime.py::test_list_show_policy_rotate_and_revoke`, which passes a minted id
    positionally through the actual CLI — the test whose intermittent failure `A68` diagnoses.
    """
    ids = [integrators_mod.generate_token()[0] for _ in range(2000)]
    # The alphabet is the property the code guarantees, so it is what gets asserted — rather than the three
    # consequences that follow from it (no `-` for argparse to read as an option, nothing needing shell
    # quoting, no `.` to move the bearer token's own separator). Asserting the guarantee cannot pass while
    # one of its consequences is broken, which the three separate predicates could.
    assert set("".join(ids)) <= set("0123456789abcdef"), "an id outside the hex alphabet"
    assert len({len(i) for i in ids}) == 1, "a variable-length id makes a truncated one hard to spot"
    # Many mints rather than one, purely for revert margin: reverting to `token_urlsafe` fails this with
    # probability 1 - 0.68**2000. The check itself cannot fail spuriously — hex satisfies it always.
