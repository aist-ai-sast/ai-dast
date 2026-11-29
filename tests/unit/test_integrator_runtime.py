import json
import re

import yaml
from dastlib.gateway import integrators as integrators_mod


def _write_policy(tmp_path, **overrides):
    policy_path = tmp_path / "policy.yaml"
    policy = {
        "connection": {"mode": "protonvpn", "on_failure": "abort"},
        "stand_confirmation": {"mode": "authorized"},
        "source_remote_auth": {"on_failure": "abort"},
        "source_pin": {"on_failure": "abort"},
        "aws_session": {"on_unavailable": "fail"},
        "prod_validation": {"on_unavailable": "record-not-tested"},
        "sqlmap": {"allow": True, "profile": "non-destructive"},
    }
    policy.update(overrides)
    policy_path.write_text(yaml.safe_dump({"autonomous_policy": policy}), encoding="utf-8")
    return policy_path


def test_operator_can_clear_targets_without_capability_edits_clearing_them_implicitly(isolated_dast, tmp_path):
    isolated_dast.run("init")
    isolated_dast.run(
        "integrator", "register", "--name", "emptyable", "--cidr", "127.0.0.1/32",
        "--targets", "example", "--policy", str(_write_policy(tmp_path)),
    )
    public_id = isolated_dast.db_rows("SELECT token_public_id FROM integrators")[0][0]
    isolated_dast.run("integrator", "update", public_id, "--capability", "targets:onboard")
    assert json.loads(isolated_dast.db_rows("SELECT allowed_targets FROM integrators")[0][0]) == ["example"]
    isolated_dast.run("integrator", "update", public_id, "--targets", "")
    assert json.loads(isolated_dast.db_rows("SELECT allowed_targets FROM integrators")[0][0]) == []
    assert isolated_dast.db_rows("SELECT target, state FROM integrator_target_access") == [("example", "revoked")]


def test_register_prints_token_once_and_never_the_stored_hash(isolated_dast, tmp_path):
    isolated_dast.run("init")
    policy_path = _write_policy(tmp_path)

    result = isolated_dast.run(
        "integrator",
        "register",
        "--name",
        "aist",
        "--cidr",
        "10.8.0.0/24",
        "--targets",
        "orbit-backend,orbit-frontend",
        "--policy",
        str(policy_path),
    )

    assert "registered integrator 'aist'" in result.stdout
    assert "token:" in result.stdout

    rows = isolated_dast.db_rows("SELECT token_public_id, token_secret_hash, allowed_targets FROM integrators")
    assert len(rows) == 1
    public_id, secret_hash, allowed_targets = rows[0]
    assert public_id in result.stdout
    # the raw secret half of the printed token must never equal what's stored
    assert secret_hash not in result.stdout
    assert "orbit-backend" in allowed_targets and "orbit-frontend" in allowed_targets


def test_register_rejects_invalid_policy_files_without_writing_an_integrator(isolated_dast, tmp_path):
    isolated_dast.run("init")
    invalid_policies = (
        {"sqlmap": {"allow": True, "profile": "os-shell"}},
        {"not_a_real_gate": {"mode": "whatever"}},
    )
    for overrides in invalid_policies:
        policy_path = _write_policy(tmp_path, **overrides)
        result = isolated_dast.run(
            "integrator",
            "register",
            "--name",
            "aist",
            "--cidr",
            "10.8.0.0/24",
            "--targets",
            "orbit-backend",
            "--policy",
            str(policy_path),
            check=False,
        )
        assert result.returncode != 0
        assert "invalid autonomous_policy" in result.stderr
    assert isolated_dast.db_rows("SELECT COUNT(*) FROM integrators")[0][0] == 0


def test_a_legacy_hyphen_leading_id_is_still_revocable(isolated_dast):
    """The deployed gateway keeps minting base64url ids until it is redeployed (`A68`), so an id beginning with
    `-` still exists in production — and argparse reads it as an option unless the caller ends the options with
    `--`. Revoking a leaked credential is the command that must not fail.

    Pinned here because this change removed the coverage the suite had by accident: every id in every test used
    to come from `token_urlsafe`, so the legacy shape reached the CLI, the registry and the scrubber everywhere.
    None does now.
    """
    isolated_dast.run("init")
    runtime = isolated_dast.load_runtime()
    conn = runtime.open_connection()
    conn.execute(
        "INSERT INTO integrators (name, allowed_cidrs, allowed_targets, token_public_id, token_secret_hash, "
        "autonomous_policy, enabled, created_at, updated_at) VALUES (?,?,?,?,?,?,1,?,?)",
        (
            "legacy",
            '["10.8.0.0/24"]',
            '["orbit-backend"]',
            "-zzEn2AGTN2j",
            "0" * 64,
            json.dumps(integrators_mod.DEFAULT_POLICY),
            "2026-07-20T00:00:00Z",
            "2026-07-20T00:00:00Z",
        ),
    )
    conn.commit()
    conn.close()

    # Without `--`, argparse takes the id for an option and the credential stays enabled.
    without = isolated_dast.run("integrator", "revoke", "-zzEn2AGTN2j", check=False)
    assert without.returncode == 2
    assert "required" in without.stderr or "unrecognized" in without.stderr

    # With argparse's end-of-options marker, the revocation goes through.
    isolated_dast.run("integrator", "revoke", "--", "-zzEn2AGTN2j")
    conn = runtime.open_connection()
    enabled = conn.execute("SELECT enabled FROM integrators WHERE token_public_id=?", ("-zzEn2AGTN2j",)).fetchone()[0]
    conn.close()
    assert enabled == 0, "the legacy-shaped credential was not actually revoked"


def test_list_show_policy_rotate_and_revoke(isolated_dast, tmp_path):
    isolated_dast.run("init")
    policy_path = _write_policy(tmp_path)
    register_result = isolated_dast.run(
        "integrator",
        "register",
        "--name",
        "aist",
        "--cidr",
        "10.8.0.0/24",
        "--targets",
        "orbit-backend",
        "--policy",
        str(policy_path),
    )
    public_id = [line for line in register_result.stdout.splitlines() if "public_id:" in line][0].split()[-1]

    list_result = isolated_dast.run("integrator", "list")
    assert "aist" in list_result.stdout
    assert "enabled" in list_result.stdout

    show_result = isolated_dast.run("integrator", "show-policy", public_id)
    assert "sqlmap" in show_result.stdout
    assert "profile=non-destructive" in show_result.stdout

    # `update` is the sixth action and the only one no case reached: an operator narrowing a
    # credential's target allowlist is a revocation in all but name, and it also writes `updated_at`,
    # which is where a clock passed as a callable rather than a stamp would land as a function repr.
    isolated_dast.run("integrator", "update", public_id, "--targets", "orbit-frontend")
    targets, updated_at = isolated_dast.db_rows(
        "SELECT allowed_targets, updated_at FROM integrators WHERE token_public_id=?", (public_id,)
    )[0]
    assert json.loads(targets) == ["orbit-frontend"]
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", updated_at), (
        f"updated_at is {updated_at!r}, not the UTC stamp the engine's clock produces"
    )

    rotate_result = isolated_dast.run("integrator", "rotate", public_id)
    assert f"rotated {public_id} ->" in rotate_result.stdout
    token_line = next(line for line in rotate_result.stdout.splitlines() if "token:" in line)
    new_public_id = token_line.split()[-1].split(".")[0]
    assert new_public_id != public_id

    # the old public_id no longer resolves
    old_show = isolated_dast.run("integrator", "show-policy", public_id, check=False)
    assert old_show.returncode != 0

    revoke_result = isolated_dast.run("integrator", "revoke", new_public_id)
    assert f"revoked {new_public_id}" in revoke_result.stdout
    list_after_revoke = isolated_dast.run("integrator", "list")
    assert "REVOKED" in list_after_revoke.stdout
