"""What a run plans its change-driven checks from: the change between it and the last run of its target.

Each run here is armed through `snapshot`, which records the head of every repository the target scopes, so
the comparison under test reads exactly what an operator's run would have recorded. The repository is a real
git repository built by the test, and every expected path and commit is stated or read from git, never from
the artifact under test.
"""

import json
import subprocess
from argparse import Namespace
from pathlib import Path

from dastlib import run_folder

from tests.conftest import write_sealed_launch


def shop_spec(*, source_pin: str = "") -> str:
    """A target scoping two directories of repository `app`, optionally pinned to that repository's head."""
    return f"""\
name: shop
description: Synthetic target whose source is one local repository.
component_type: spa-frontend
product_family: shop
environments:
  default_tier: prod
  prod: {{rules: read-only, addresses: {{shop: "https://shop.example.test"}}}}
auth:
  methods:
    - {{id: form-login, type: form}}
  accounts:
    - {{ref: shop-user, role: "standard user"}}
schema_urls: {{}}
sources:
  - {{repo: app, path: api, role: "public API"}}
  - {{repo: app, path: lib, role: "shared library"}}
{source_pin}assets:
  - id: shop
    required_checks:
      - {{id: AUTHN, skill: auth, scope: "login/session handling"}}
"""


OTHER_SPEC = """\
name: other
description: A second target, armed between the two runs of `shop`.
component_type: spa-frontend
product_family: other
environments:
  default_tier: prod
  prod: {rules: read-only, addresses: {other: "https://other.example.test"}}
auth:
  methods:
    - {id: form-login, type: form}
  accounts:
    - {ref: other-user, role: "standard user"}
schema_urls: {}
assets:
  - id: other
    required_checks:
      - {id: AUTHN, skill: auth, scope: "login/session handling"}
"""


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.email=t@example.test", "-c", "user.name=t", *args],
        cwd=repo, check=True, capture_output=True, text=True,
    ).stdout.strip()


def commit(repo: Path, files: dict[str, str], message: str) -> str:
    """Write `files` into `repo`, commit them, and answer the new head."""
    for relative, text in files.items():
        path = repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", message)
    return git(repo, "rev-parse", "HEAD")


def two_runs_of_shop(isolated_dast, *, source_pin: str = ""):
    """`shop` armed twice around one commit to `app`, with `other` armed in between.

    Answers the two heads `app` was at when each `shop` run was armed.
    """
    isolated_dast.run("init")
    isolated_dast.add_target("shop", shop_spec(source_pin=source_pin))
    isolated_dast.add_target("other", OTHER_SPEC)
    repo = isolated_dast.root / "project" / "source-target" / "app"
    repo.mkdir(parents=True)
    git(repo, "init", "-q")
    first = commit(repo, {"api/a.py": "one\n", "lib/b.py": "b\n", "docs/readme.md": "r\n"}, "first")
    isolated_dast.arm("2026-08-18_prod_deep_shop", "shop")
    isolated_dast.arm("2026-08-19_prod_deep_other", "other")
    second = commit(repo, {"api/a.py": "two\n", "lib/c.py": "c\n", "docs/readme.md": "r2\n"}, "second")
    isolated_dast.arm("2026-08-20_prod_deep_shop", "shop")
    return first, second


def test_the_changeset_command_stores_the_scoped_change_since_the_previous_run_of_the_target(isolated_dast):
    """`changeset` writes the artifact `dast-change-analyst` reads, at the address the run folder owns.

    The baseline is the previous run of the SAME target, the references are the heads each run recorded, and
    only paths inside the target's declared sources are listed: `docs/` changed too and is not in scope.
    """
    first, second = two_runs_of_shop(isolated_dast)
    runtime = isolated_dast.load_runtime()

    isolated_dast.load_command("changeset", runtime)(Namespace(cmd="changeset", run_id="2026-08-20_prod_deep_shop"))

    stored = run_folder.change_intelligence_file(runtime.layout.runs_dir, "2026-08-20_prod_deep_shop")
    artifact = json.loads(Path(stored).read_text(encoding="utf-8"))
    assert artifact["target_name"] == "shop"
    assert artifact["baseline_run_id"] == "2026-08-18_prod_deep_shop"
    assert artifact["comparison_basis"] == "previous-same-target-run"
    assert {(row["path"], row["change_type"]) for row in artifact["changes"]} == {
        ("api/a.py", "M"),
        ("lib/c.py", "A"),
    }
    assert artifact["summary"] == {"files_total": 2, "by_change_type": {"A": 1, "M": 1}}
    [comparison] = artifact["repo_comparisons"]
    assert (comparison["repo"], comparison["previous_ref"], comparison["current_ref"]) == ("app", first, second)
    assert comparison["reference_basis"] == "source_head"
    lib_change = next(row for row in artifact["changes"] if row["path"] == "lib/c.py")
    assert lib_change["scope_roles"] == ["shared library"]


def test_a_pinned_repository_is_compared_between_the_commits_each_run_pinned(isolated_dast):
    """A target that pins its source compares the pinned commits, over the pin's diff paths as well."""
    first, second = two_runs_of_shop(
        isolated_dast,
        source_pin="source_pin: [{method: branch-tip, repo: app, branch: main, diff_paths: [docs]}]\n",
    )
    runtime = isolated_dast.load_runtime()

    isolated_dast.load_command("changeset", runtime)(Namespace(cmd="changeset", run_id="2026-08-20_prod_deep_shop"))

    artifact = json.loads(
        Path(run_folder.change_intelligence_file(runtime.layout.runs_dir, "2026-08-20_prod_deep_shop")).read_text()
    )
    assert artifact["source_pin"]["used_for_diff"] is True
    assert (artifact["source_pin"]["previous_ref"], artifact["source_pin"]["current_ref"]) == (first[:12], second[:12])
    [comparison] = artifact["repo_comparisons"]
    assert comparison["reference_basis"] == "source_pin"
    assert (comparison["previous_ref"], comparison["current_ref"]) == (first[:12], second[:12])
    assert {row["path"] for row in artifact["changes"]} == {"api/a.py", "lib/c.py", "docs/readme.md"}


def test_a_run_armed_without_a_target_gets_an_empty_change_artifact(isolated_dast):
    """A run with no target has nothing to compare, and says so rather than borrowing another run's scope.

    An earlier untargeted run exists, so a baseline chosen for an empty target name would find it.
    """
    isolated_dast.run("init")
    run_id = "2026-08-20_prod_deep_untargeted"
    for armed in ("2026-08-19_prod_deep_untargeted", run_id):
        isolated_dast.run("snapshot", "--run-id", armed, "--type", "deep", "--stand", "prod", "--hosts", "")
    runtime = isolated_dast.load_runtime()

    isolated_dast.load_command("changeset", runtime)(Namespace(cmd="changeset", run_id=run_id))

    artifact = json.loads(Path(run_folder.change_intelligence_file(runtime.layout.runs_dir, run_id)).read_text())
    assert artifact["target_name"] == ""
    assert artifact["baseline_run_id"] == ""
    assert artifact["source_scope"] == []
    assert artifact["source_pin"] == {
        "configured": False,
        "repo": "",
        "current_ref": "",
        "previous_ref": "",
        "diff_paths": [],
        "used_for_diff": False,
    }
    assert artifact["repo_comparisons"] == []


def test_a_re_test_between_two_runs_hides_none_of_the_change_from_the_later_one(isolated_dast):
    """A re-test looks at its findings and analyses no change, so what changed before it is still unread."""
    isolated_dast.run("init")
    isolated_dast.add_target("shop", shop_spec())
    repo = isolated_dast.root / "project" / "source-target" / "app"
    repo.mkdir(parents=True)
    git(repo, "init", "-q")
    first = commit(repo, {"api/a.py": "one\n"}, "first")
    isolated_dast.arm("2026-08-18_prod_deep_shop", "shop")
    commit(repo, {"api/a.py": "two\n"}, "second")
    isolated_dast.run(
        "snapshot", "--run-id", "2026-08-19_prod_retest_shop", "--type", "retest", "--stand", "prod",
        "--target", "shop", "--tier", "prod", "--env-rules", "read-only", "--hosts", "")
    write_sealed_launch(isolated_dast.history_dir / "runs", "2026-08-19_prod_retest_shop",
                        target="shop", prepared={"run_type": "retest"})
    commit(repo, {"lib/c.py": "c\n"}, "third")
    isolated_dast.arm("2026-08-20_prod_light_shop", "shop", run_type="light")
    runtime = isolated_dast.load_runtime()

    isolated_dast.load_command("changeset", runtime)(Namespace(cmd="changeset", run_id="2026-08-20_prod_light_shop"))

    artifact = isolated_dast.read_json(Path(
        run_folder.change_intelligence_file(runtime.layout.runs_dir, "2026-08-20_prod_light_shop")))
    assert artifact["baseline_run_id"] == "2026-08-18_prod_deep_shop"
    assert {row["path"] for row in artifact["changes"]} == {"api/a.py", "lib/c.py"}
    assert artifact["repo_comparisons"][0]["previous_ref"] == first
