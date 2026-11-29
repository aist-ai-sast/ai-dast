import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from dastlib import org_config
from dastlib.contract_diff import (
    ContractDiffSchemaError,
    evaluate,
    validate_verdict,
)
from dastlib.layout import resolve_project_layout

from tests.conftest import REPO_ROOT, load_script


def _rule(rid, kind="policy"):
    return {"id": rid, "rule": f"rule text for {rid}", "kind": kind}


def _verdict(inventory, checks, change_type="reformulation"):
    return {
        "file": "example.md",
        "change_type": change_type,
        "rule_inventory_old": inventory,
        "checks": checks,
    }


def test_all_preserved_passes():
    verdict = _verdict(
        [_rule("a"), _rule("b")],
        [
            {"id": "a", "status": "preserved", "where_in_new": "L1", "note": ""},
            {"id": "b", "status": "preserved", "where_in_new": "L2", "note": ""},
        ],
    )
    result = evaluate(verdict)
    assert result.passed is True
    assert result.rule_count == 2
    assert result.summary().startswith("PASS")


def test_a_dropped_or_weakened_rule_fails():
    for bad_status in ("dropped", "weakened"):
        verdict = _verdict(
            [_rule("a"), _rule("b")],
            [
                {"id": "a", "status": "preserved", "where_in_new": "L1", "note": ""},
                {"id": "b", "status": bad_status, "where_in_new": None, "note": "gone"},
            ],
        )
        result = evaluate(verdict)
        assert result.passed is False
        assert [c["id"] for c in result.regressions] == ["b"]
        assert bad_status in result.summary()


def test_unaccounted_rule_fails_even_if_others_preserved():
    # 'b' has no check at all — an incomplete diff must not pass.
    verdict = _verdict(
        [_rule("a"), _rule("b")],
        [{"id": "a", "status": "preserved", "where_in_new": "L1", "note": ""}],
    )
    result = evaluate(verdict)
    assert result.passed is False
    assert result.unaccounted_ids == ["b"]


def test_check_referencing_unknown_rule_fails():
    verdict = _verdict(
        [_rule("a")],
        [
            {"id": "a", "status": "preserved", "where_in_new": "L1", "note": ""},
            {"id": "ghost", "status": "preserved", "where_in_new": "L9", "note": ""},
        ],
    )
    result = evaluate(verdict)
    assert result.passed is False
    assert result.unknown_check_ids == ["ghost"]


def test_multiple_regressions_reported():
    verdict = _verdict(
        [_rule("a"), _rule("b"), _rule("c")],
        [
            {"id": "a", "status": "dropped", "where_in_new": None, "note": ""},
            {"id": "b", "status": "weakened", "where_in_new": "L2", "note": ""},
            {"id": "c", "status": "preserved", "where_in_new": "L3", "note": ""},
        ],
    )
    result = evaluate(verdict)
    assert result.passed is False
    assert {c["id"] for c in result.regressions} == {"a", "b"}


def test_malformed_verdict_raises():
    malformed_verdicts = (
        {},
        {"rule_inventory_old": [], "checks": []},
        {"rule_inventory_old": [{"id": "a", "rule": "x", "kind": "nope"}], "checks": []},
        {"rule_inventory_old": [{"id": "", "rule": "x", "kind": "policy"}], "checks": []},
        {"rule_inventory_old": [_rule("a")], "checks": [{"id": "a", "status": "maybe"}]},
        {"rule_inventory_old": "not-a-list", "checks": []},
    )
    for broken in malformed_verdicts:
        with pytest.raises(ContractDiffSchemaError):
            evaluate(broken)


def test_duplicate_inventory_id_raises():
    with pytest.raises(ContractDiffSchemaError):
        validate_verdict(_verdict([_rule("a"), _rule("a")], []))


def test_provider_openapi_snapshot_is_deterministic_and_contains_v2_contract(isolated_dast):
    gateway = isolated_dast.load_gateway_module()
    snapshot_path = REPO_ROOT / "contracts" / "dast-integration.openapi.json"
    with open(snapshot_path, encoding="utf-8") as handle:
        snapshot = json.load(handle)

    assert snapshot == gateway.app.spec
    assert not any(path.startswith("/integrations/v1/") for path in snapshot["paths"])
    assert snapshot["paths"]["/integrations/v2/runs"]["post"]["operationId"] == "startRunV2"
    assert "trigger" not in snapshot["components"]["schemas"]["V2RunRequestSchema"]["required"]
    target_schema = snapshot["components"]["schemas"]["V2TargetSchema"]
    assert target_schema["properties"]["launch_requirements"] == {"items": {"type": "string"}, "type": "array"}
    assert snapshot["components"]["securitySchemes"]["BearerAuth"] == {
        "type": "http",
        "scheme": "bearer",
        "bearerFormat": "integrator-token",
    }
    error_schema = snapshot["components"]["schemas"]["V2ErrorSchema"]
    # `field` and `allowed` are what let a form point at the input a refusal is about instead of
    # showing its sentence; both are always present, blank and empty when it is about no one input.
    assert set(error_schema["properties"]) == {
        "code", "message", "retryable", "correlation_id", "field", "allowed",
    }
    from dastlib.integration_contract import ContractErrorCode

    assert set(error_schema["properties"]["code"]["enum"]) == {code.value for code in ContractErrorCode}
    assert snapshot["paths"]["/integrations/v2/runs"]["post"]["responses"]["400"]["content"]["application/json"][
        "schema"
    ] == {"$ref": "#/components/schemas/V2ErrorSchema"}


def test_openapi_generator_isolates_the_engine_from_the_box(tmp_path):
    """The generator imports `integration_gateway`, and that import writes: it calls
    `gateway.supervisor.reconcile_on_startup`, which for any run still marked `running` writes its resolved
    status back to the database. So an unpinned engine location means this script mutates whatever runtime
    tree the box resolves to — the live one, on the engine box.

    This is the only thing that guards it. The script is linted and compiled by CI, but neither of those can
    see where it points the engine; the committed artifact is pinned by the snapshot test above — but that
    builds
    the spec through the fixture rather than through this script, so a wrong env name here is invisible to
    it.

    **Two assertions, because one of them is weak.** The end-to-end half — run it and check nothing landed
    in the sentinel — detects only the `DAST_DB` pin: measured by removing each pin in turn, only that one
    produces an observable write (`history.db`, from the `reconcile_on_startup` update). The others are read
    at import and written to by nothing during it.

    So the second half asserts **resolution** instead of a write, over `engine_pins` — the same dict the
    generator applies. It asserts every key `engine_pins` returns, checked by comparing the two sets, so a
    pin added later is covered or the comparison fails.
    """
    sentinel = tmp_path / "must-stay-empty"
    sentinel.mkdir()
    output = tmp_path / "generated.openapi.json"

    hostile = os.environ.copy()
    hostile.update(
        {
            "DAST_HIST": str(sentinel),
            "DAST_DB": str(sentinel / "history.db"),
            "DAST_REPORTS": str(sentinel / "reports"),
            "DAST_OPERATOR_WORKSPACE": str(sentinel / "operator-workspace"),
            "DAST_INSTANCE_ROOT": str(sentinel),
        }
    )

    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "generate-integration-openapi.py"), "--output", str(output)],
        cwd=REPO_ROOT,
        env=hostile,
        capture_output=True,
        text=True,
    )

    assert proc.returncode == 0, f"generator failed:\n{proc.stdout}\n{proc.stderr}"
    assert list(sentinel.iterdir()) == [], (
        f"the generator wrote into the location the box exported: {list(sentinel.iterdir())}"
    )
    committed = (REPO_ROOT / "contracts" / "dast-integration.openapi.json").read_text(encoding="utf-8")
    assert output.read_text(encoding="utf-8") == committed, (
        "the generated artifact differs from the committed one; regenerate it deliberately"
    )

    # Every pin, not just the one with an observable write: each location must resolve where the generator
    # intends even when the box exports something else for it.
    generator = _load_generator()
    runtime = tmp_path / "throwaway"
    pins = generator.engine_pins(runtime)
    resolved_env = {**hostile, **pins}
    layout = resolve_project_layout(resolved_env)

    # Runtime and target data resolve inside the throwaway tree.
    for label, resolved in (
        ("history_dir", layout.history_dir),
        ("database_path", layout.database_path),
        ("reports_dir", layout.reports_dir),
        ("operator_workspace_dir", layout.operator_workspace_dir),
        ("target_specs_dir", layout.target_specs_dir),
    ):
        assert Path(resolved).is_relative_to(runtime), f"{label} resolves to {resolved}, outside {runtime}"

    # The two that deliberately point at the checkout rather than the throwaway tree. `ORG_CONFIG` is the
    # consequential one: its whole purpose is to make the artifact a function of the checkout rather than of
    # the machine, and dropping it leaves both assertions above green — `hostile` does not set it, so the
    # generator would resolve the same org.yaml through `DAST_PROJ` and the artifact would compare equal.
    assert layout.project_root == str(REPO_ROOT)
    assert layout.instance_root == str(runtime)
    assert org_config.org_config_path(layout.project_root, env=resolved_env) == str(
        REPO_ROOT / "dast" / "config" / "org.yaml"
    )

    # Nothing in `engine_pins` is left unasserted: the set of keys this test checks must equal what it
    # returns, so an added pin cannot be silently uncovered.
    assert set(pins) == {
        "DAST_PROJ",
        "DAST_INSTANCE_ROOT",
        "DAST_HIST",
        "DAST_DB",
        "DAST_REPORTS",
        "DAST_OPERATOR_WORKSPACE",
        "DAST_ORG_CONFIG",
        "DAST_TARGETS_ROOT",
    }


def _load_generator():
    return load_script(REPO_ROOT / "scripts" / "generate-integration-openapi.py",
                       "dast_openapi_generator")
