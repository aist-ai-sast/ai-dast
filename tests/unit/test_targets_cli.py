import dataclasses
import json

from dastlib.cli import composition as composition_mod

#: Registered by the case that reads it back, so the command's own answer is what is asserted and an
#: edit to a live target cannot change it.
_ADMINUI_SPEC = """\
name: adminui
description: Synthetic administration SPA served beside the product.
component_type: spa-frontend
product_family: camstack
environments:
  default_tier: test
  test: {host: "https://admin.example.test", rules: full}
schema_urls: {}
required_checks:
  - {id: AUTHN, skill: auth, scope: "the login gate"}
"""


def test_targets_show_returns_target_payload(isolated_dast):
    isolated_dast.run("init")
    isolated_dast.add_target("adminui", _ADMINUI_SPEC)

    result = isolated_dast.run("targets", "show", "adminui")
    payload = json.loads(result.stdout)

    assert payload["name"] == "adminui"
    assert payload["component_type"] == "spa-frontend"
    assert payload["product_family"] == "camstack"
    assert payload["required_checks"]


def test_targets_skill_path_resolves_shipped_skills_and_refuses_an_unknown_one(isolated_dast):
    top_level = isolated_dast.run("targets", "skill-path", "monthly-dast")
    assert top_level.stdout.strip() == ".claude/commands/monthly-dast.md"

    nested = isolated_dast.run("targets", "skill-path", "xss")
    assert nested.stdout.strip() == ".claude/commands/checks/xss.md"
    result = isolated_dast.run("targets", "skill-path", "no-such-skill", check=False)
    assert result.returncode != 0
    assert "not found" in result.stdout


def test_skill_index_flags_duplicate_basenames_across_subfolders(isolated_dast, tmp_path):
    runtime = isolated_dast.load_runtime()
    fake_skills_dir = tmp_path / "commands"
    (fake_skills_dir / "checks").mkdir(parents=True)
    (fake_skills_dir / "xss.md").write_text("top-level xss")
    (fake_skills_dir / "checks" / "xss.md").write_text("nested xss")
    (fake_skills_dir / "unique.md").write_text("only one")
    # The skills directory is derived from the resolved project root, so the substitution is a
    # replaced layout rather than an assignment on a frozen record.
    layout = dataclasses.replace(runtime.layout, project_root=str(tmp_path))
    (tmp_path / ".claude").mkdir(exist_ok=True)
    fake_skills_dir.rename(tmp_path / ".claude" / "commands")

    paths_by_basename, duplicates = composition_mod.read_skill_index(layout)

    assert duplicates == ["xss"]
    assert "unique" in paths_by_basename
    assert "xss" in paths_by_basename  # one of the two colliding paths, deterministically the first found
