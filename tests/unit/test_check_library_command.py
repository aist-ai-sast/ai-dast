"""An instance takes the shared checks before a run, and only where its engine can run them."""

import json
import os

import pytest
import yaml

from tests.helpers.git_targets import git, push_all, track
from tests.unit.test_dast_runner import RUN_ID, _publish as _launch, _runner, spool_root  # noqa: F401

TARGET_CHECK = "---\narguments: [target_url]\n---\n"


@pytest.fixture
def instance(isolated_dast, tmp_path):
    """An instance one version behind its library; `publish` moves the library on."""
    author, remote = tmp_path / "author", tmp_path / "library.git"
    checks = tmp_path / "instance" / ".claude" / "commands" / "checks"
    author.mkdir()
    (author / "stomp.md").write_text(TARGET_CHECK, encoding="utf-8")
    track(author, remote)
    checks.parent.mkdir(parents=True)
    git(tmp_path, "clone", "--quiet", str(remote), str(checks))
    credentials = tmp_path / "library-credentials.json"
    credentials.write_text('{"checks-publisher": {"secret": "unused by a local remote"}}', encoding="utf-8")
    organisation = tmp_path / "library-org.yaml"
    organisation.write_text(yaml.safe_dump({"creds_path": str(credentials), "checks": {"library": {
        "accepted_branch": "main", "growth_branch": "growth", "author_name": "Growth",
        "author_email": "growth@example.test", "credential_ref": "checks-publisher"}}}), encoding="utf-8")
    isolated_dast.env.update(DAST_PROJ=str(tmp_path / "instance"), DAST_ORG_CONFIG=str(organisation))

    def publish(text):
        (author / "stomp.md").write_bytes(text)
        push_all(author, "stomp")

    def adopt():
        return json.loads(isolated_dast.run("check-library", "--adopt").stdout)

    return publish, adopt, checks / "stomp.md"


def test_an_instance_takes_the_latest_checks(instance):
    publish, adopt, check = instance
    publish(TARGET_CHECK.encode() + b"learned\n")

    assert adopt()["changed"] is True
    assert check.read_text(encoding="utf-8").endswith("learned\n")


@pytest.mark.parametrize("unusable", [b"---\narguments: [an_argument_of_a_newer_engine]\n---\n", b"\xff\xfe"])
def test_an_instance_keeps_its_checks_when_one_of_the_latest_cannot_run_here(instance, unusable):
    publish, adopt, check = instance
    publish(unusable)

    answer = adopt()

    assert answer["changed"] is False
    assert "stomp" in answer["held"]
    assert check.read_text(encoding="utf-8") == TARGET_CHECK


@pytest.mark.parametrize(("github_answers", "status"), [(True, 0), (False, 1)])
def test_a_release_learns_whether_the_instance_can_offer_its_checks(instance, isolated_dast, tmp_path,
                                                                    github_answers, status):
    client = tmp_path / "client" / "gh"
    client.parent.mkdir()
    client.write_text(f"#!/bin/sh\necho 0\nexit {0 if github_answers else 1}\n", encoding="utf-8")
    client.chmod(0o755)
    isolated_dast.env["PATH"] = f"{client.parent}:{os.environ['PATH']}"

    assert isolated_dast.run("check-library", check=False).returncode == status
    assert git(tmp_path, "ls-remote", "--heads", str(tmp_path / "library.git"), "growth") == "", "nothing is published"


@pytest.mark.parametrize("credential_ref", ["checks-publisher", None])
def test_an_instance_shares_its_checks_with_its_own_token_or_the_account_s_github_login(
        instance, isolated_dast, tmp_path, credential_ref):
    organisation = tmp_path / "library-org.yaml"
    declared = yaml.safe_load(organisation.read_text(encoding="utf-8"))
    if credential_ref is None:
        del declared["checks"]["library"]["credential_ref"], declared["creds_path"]
        organisation.write_text(yaml.safe_dump(declared), encoding="utf-8")
    token = "unused by a local remote" if credential_ref else ""
    client = tmp_path / "client" / "gh"
    client.parent.mkdir()
    client.write_text(f'#!/bin/sh\necho 0\n[ "$GH_TOKEN" = "{token}" ]\n', encoding="utf-8")
    client.chmod(0o755)
    isolated_dast.env["PATH"] = f"{client.parent}:{os.environ['PATH']}"

    assert isolated_dast.run("check-library", check=False).returncode == 0


@pytest.mark.parametrize(("another_run_driven", "used"), [(False, "learned\n"), (True, TARGET_CHECK)])
def test_a_new_run_starts_from_the_latest_checks_unless_another_is_live(
        instance, isolated_dast, spool_root, tmp_path, monkeypatch, another_run_driven, used):  # noqa: F811
    publish, _adopt, check = instance
    publish(b"learned\n")
    runner = _runner()
    _launch(spool_root, run_id=RUN_ID)
    seen = []
    monkeypatch.setattr(runner, "execute_run", lambda **_run: seen.append(check.read_text(encoding="utf-8")))
    monkeypatch.setattr(runner.runner_engine_mod, "engine_json", lambda _root, arguments: (
        0, json.loads(isolated_dast.run(*arguments).stdout)))
    other = "b" * 32
    (tmp_path / "dast" / "runtime" / "runs" / other).mkdir(parents=True)
    lease = runner.driver_authority_mod.acquire(str(tmp_path), other) if another_run_driven else None

    runner.serve(runs_root=spool_root, project_root=str(tmp_path), scan_cli="/bin/true", poll_seconds=0, iterations=1)

    if lease is not None:
        lease.close()
    assert seen == [used]
