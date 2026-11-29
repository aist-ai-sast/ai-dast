"""`DAST_*` is the one environment prefix the engine reads. There is no second spelling.

These pin that each reader — the layout resolver, the org-config path and the durability gate — consults
the canonical name and only that one, so a second spelling reintroduced anywhere fails a test rather
than changing a default silently.
"""

from pathlib import Path

from dastlib import org_config
from dastlib.layout import resolve_project_layout
from dastlib.store import sync_runtime as sync_runtime_mod


def test_every_environment_reader_uses_the_canonical_prefix_and_ignores_the_retired_one(
    isolated_dast, tmp_path, monkeypatch
):
    project_root = tmp_path / "repo"
    history_dir = tmp_path / "runtime-history"
    layout = resolve_project_layout({"DAST_PROJ": str(project_root), "DAST_HIST": str(history_dir)})
    assert layout.project_root == str(project_root)
    assert layout.history_dir == str(history_dir)
    legacy_root = tmp_path / "legacy"
    legacy_layout = resolve_project_layout({"LEGACY_DAST_PROJ": str(legacy_root)})
    assert legacy_layout.project_root != str(legacy_root)
    assert legacy_layout.project_root == resolve_project_layout({}).project_root

    override = tmp_path / "org.yaml"
    override.write_text("repos: {}\n", encoding="utf-8")
    assert org_config.org_config_path(str(tmp_path), env={"DAST_ORG_CONFIG": str(override)}) == str(override)
    assert org_config.org_config_path(str(tmp_path), env={"LEGACY_DAST_ORG_CONFIG": str(override)}) == str(
        Path(tmp_path) / "dast" / "config" / "org.yaml"
    )

    monkeypatch.setenv("DAST_REQUIRE_DURABLE", "0")
    assert sync_runtime_mod.durable_push_required() is False
    monkeypatch.setenv("DAST_REQUIRE_DURABLE", "1")
    assert sync_runtime_mod.durable_push_required() is True
    monkeypatch.delenv("DAST_REQUIRE_DURABLE", raising=False)
    assert sync_runtime_mod.durable_push_required() is True

    for blank in ("", "   ", "\t"):
        monkeypatch.setenv("DAST_REQUIRE_DURABLE", blank)
        assert sync_runtime_mod.durable_push_required() is True, f"blank value {blank!r} disabled the gate"

    # Every value the docstring documents as opting out. This catches the code dropping one; it cannot
    # catch a value added to both code and docstring, which is what a third copy of a set can and cannot do.
    for off in ("0", "false", "no", "off", "OFF", " no "):
        monkeypatch.setenv("DAST_REQUIRE_DURABLE", off)
        assert sync_runtime_mod.durable_push_required() is False, f"{off!r} did not opt out"
