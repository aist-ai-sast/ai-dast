"""The exit codes an agent contract gates on, and the registry rows that reach them.

Two classes of case, and each exists because the service underneath is well covered while the thing a
caller actually reads is not.

**The exit code IS the contract.** `scenario-source-driven.md` treats a non-zero `assert-synced` as a
blocking stale-source signal; `monthly-dast.md` gates the whole subagent fan-out on `subagent-canary`'s
exit 3. Delete the `sys.exit(...)` and the service still reports the problem, the JSON still prints, and
an orchestrator gating on the status proceeds anyway. Nothing else in the suite executes those lines.

**The row is what supplies the arguments.** A handler driven directly by its module never executes the
registry row that decides which locations and which store handle it is given — which is how `changeset`
and `diff` came to be dispatched to the module they had just left with the suite still green. These cases
drive through `load_command`, so a row pointing at the wrong module or passing the wrong location fails.
"""

import json
from argparse import Namespace
from pathlib import Path

import pytest
from dastlib import run_folder
from dastlib.store import sync_runtime as sync_runtime_mod

#: Registered by the case that lists it, so the listing's own answer is what is asserted and an edit to
#: a live target cannot decide whether this case passes.
_ADMINUI_SPEC = """\
name: adminui
description: Synthetic administration SPA served beside the product.
component_type: spa-frontend
product_family: camstack
environments:
  default_tier: test
  test: {rules: full, addresses: {adminui: "https://admin.example.test"}}
schema_urls: {}
assets:
  - id: adminui
    required_checks:
      - {id: AUTHN, skill: auth, scope: "the login gate"}
"""


def _repo(tmp_path, name, *, synced):
    """A real origin plus a clone, either at its tip or one commit behind it."""
    import subprocess

    origin = tmp_path / (name + "-origin")
    clone = tmp_path / "source-target" / name
    clone.parent.mkdir(exist_ok=True)
    origin.mkdir()

    def git(cwd, *args):
        subprocess.run(
            ["git", *args],
            cwd=cwd,
            check=True,
            capture_output=True,
            env={
                "HOME": str(tmp_path),
                "PATH": "/usr/bin:/bin",
                "GIT_AUTHOR_NAME": "t",
                "GIT_AUTHOR_EMAIL": "t@t",
                "GIT_COMMITTER_NAME": "t",
                "GIT_COMMITTER_EMAIL": "t@t",
            },
        )

    git(origin, "init", "--initial-branch=main", ".")
    (origin / "file.txt").write_text("one", encoding="utf-8")
    git(origin, "add", "file.txt")
    git(origin, "commit", "-m", "one")
    git(tmp_path, "clone", str(origin), str(clone))
    if not synced:
        # Behind the tip AND locally modified in the same file: `assert_synced` fetches and detaches onto
        # the tip, so a clone that is merely behind — or that carries local commits on its branch —
        # reaches the tip and keeps whatever it had. Only a move that would overwrite uncommitted work
        # cannot be made, so that is the state the command must refuse rather than destroy.
        (origin / "file.txt").write_text("two", encoding="utf-8")
        git(origin, "commit", "-am", "two")
        (clone / "file.txt").write_text("local", encoding="utf-8")
    return clone


def _with_repo(runtime, name, path):
    """A runtime whose repo map resolves `name` under a project root of this test's own.

    The project root moves with the map: a repo location names a directory under the sources root, so a clone
    reachable by an absolute value would be a clone the read boundary does not cover.
    """
    import dataclasses

    repos = dict(runtime.settings.repos)
    repos[name] = name
    project_root = str(path.parent.parent)
    return dataclasses.replace(
        runtime,
        settings=dataclasses.replace(
            runtime.settings, repos=repos,
            layout=dataclasses.replace(runtime.settings.layout, instance_root=project_root)),
    )


def _run_awaiting_its_growth(isolated_dast, run_id, *, published, growth=None):
    """A run folder as Phase 9 leaves it, with the publication gate `land` reads set either way."""
    run_dir = isolated_dast.history_dir / "runs" / run_id
    (run_dir / "artifacts").mkdir(parents=True)
    (run_dir / "work").mkdir()
    (run_dir / "run-state.json").write_text(json.dumps({"audit_done": True}), encoding="utf-8")
    (run_dir / "work" / "jobs.json").write_text(
        json.dumps({"version": 1, "run_id": run_id, "jobs": [
            {"job_id": "phase-8-publish", "status": "completed" if published else "pending"}]}),
        encoding="utf-8")
    if growth is not None:
        (run_dir / "artifacts" / "skill-growth.json").write_text(growth, encoding="utf-8")
    return run_id


def test_apply_skill_growth_tells_a_caller_whether_anything_reached_the_corpus(isolated_dast, capsys):
    """`dast apply-skill-growth` is the re-attempt path, so its exit code is what a caller acts on.

    Nothing landing is the ordinary answer, not a crash: a run whose own stage preserved its growth
    is re-attempted later, and the operator needs "still nothing" to read differently from "done".
    Read as success, a corpus that never grew looks like one that grew on every run.
    """
    runtime = isolated_dast.load_runtime()
    held = _run_awaiting_its_growth(isolated_dast, "2026-01-01_held", published=False)
    landed = _run_awaiting_its_growth(isolated_dast, "2026-01-01_landed", published=True)

    assert isolated_dast.load_command("apply-skill-growth", runtime)(
        Namespace(cmd="apply-skill-growth", run_id=held)) == 4
    held_payload = json.loads(capsys.readouterr().out)
    assert "did not durably publish" in held_payload["skipped_reason"]

    assert isolated_dast.load_command("apply-skill-growth", runtime)(
        Namespace(cmd="apply-skill-growth", run_id=landed)) == 0
    assert json.loads(capsys.readouterr().out)["applied"] == []


def test_apply_skill_growth_refuses_a_torn_proposal_instead_of_raising_at_its_caller(
        isolated_dast, capsys):
    """A proposal artifact that does not parse is a refusal with the same code, and says which it was.

    The two outcomes call for different work — a preserved landing waits on the tree, a fault waits
    on a fix — and a traceback is neither: it names no run and carries no status a caller can read.
    """
    runtime = isolated_dast.load_runtime()
    torn = _run_awaiting_its_growth(
        isolated_dast, "2026-01-01_torn", published=True, growth="{not json")

    assert isolated_dast.load_command("apply-skill-growth", runtime)(
        Namespace(cmd="apply-skill-growth", run_id=torn)) == 4
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "skill growth could not be settled" in captured.err


def test_apply_skill_growth_reports_a_git_fault_as_a_refusal_not_a_traceback(isolated_dast, capsys, monkeypatch):
    """A git fault while landing is one of the faults `land` records, so the re-attempt answers it with 4."""
    from dastlib.run import skill_updates
    from git import InvalidGitRepositoryError

    runtime = isolated_dast.load_runtime()
    run_id = _run_awaiting_its_growth(isolated_dast, "2026-01-01_gitfault", published=True)

    def no_repository(*_args):
        raise InvalidGitRepositoryError("/corpus")

    monkeypatch.setattr(skill_updates, "_land", no_repository)

    assert isolated_dast.load_command("apply-skill-growth", runtime)(
        Namespace(cmd="apply-skill-growth", run_id=run_id)) == 4
    assert "InvalidGitRepositoryError" in capsys.readouterr().err


def test_assert_synced_exits_non_zero_when_the_checkout_cannot_be_moved(isolated_dast, tmp_path, capsys):
    """A checkout that cannot be brought to the tip has to be a failed STEP, not a printed remark.

    The contract reads the exit code and blocks the run on it. With the refusal reduced to a print, the
    run proceeds to scan a stand against source that does not match what is deployed on it.
    """
    runtime = _with_repo(isolated_dast.load_runtime(), "probe", _repo(tmp_path, "probe", synced=False))
    args = Namespace(cmd="assert-synced", repo="probe", ref="main")

    with pytest.raises(SystemExit) as refusal:
        isolated_dast.load_command("assert-synced", runtime)(args)

    assert refusal.value.code == 1
    printed = capsys.readouterr().out
    assert json.loads(printed.splitlines()[0])["ok"] is False
    assert "FAIL:" in printed


def test_assert_synced_exits_zero_when_the_checkout_matches_its_origin(isolated_dast, tmp_path, capsys):
    """The other half: the refusal may not fire on a synced checkout, or every run blocks."""
    runtime = _with_repo(isolated_dast.load_runtime(), "probe", _repo(tmp_path, "probe", synced=True))

    isolated_dast.load_command("assert-synced", runtime)(Namespace(cmd="assert-synced", repo="probe", ref="main"))

    assert json.loads(capsys.readouterr().out.splitlines()[0])["ok"] is True


def test_pin_source_exits_non_zero_when_the_pin_cannot_be_resolved(isolated_dast, capsys):
    """The refusal this command exists for: a pin it could not resolve may not read as a pin.

    Reached through a spec whose `source_pin` names a repository that is not a checkout, which is what
    `SourcePinError` is raised for — NOT through an unknown target, which exits at the shared prologue
    every command in this module has and would leave this handler's own refusal untested.
    """
    import dataclasses

    from dastlib.registry import targets as targets_mod

    spec = targets_mod.TargetSpec.from_mapping(
        {
            "name": "probe-target",
            "description": "d",
            "component_type": "api-backend",
            "product_family": "probe",
            "environments": {
                "default_tier": "test", "test": {"addresses": {"app": "https://test.invalid"}, "rules": "full"},
            },
            "source_pin": [{"method": "branch-tip", "repo": "a-repo-that-is-not-checked-out", "branch": "main"}],
            "assets": [{"id": "app", "required_checks": [{"id": "AUTH", "skill": "auth"}]}],
        }
    )
    runtime = dataclasses.replace(isolated_dast.load_runtime(), load_spec=lambda name: spec)
    args = Namespace(
        cmd="pin-source", target="probe-target", host="", branch="", token_file="", no_checkout=True, fetch=False
    )

    with pytest.raises(SystemExit) as refusal:
        isolated_dast.load_command("pin-source", runtime)(args)

    assert refusal.value.code == 1
    assert capsys.readouterr().out.startswith("FAIL: ")


def test_pin_source_prints_the_resolved_pin_when_it_succeeds(isolated_dast, tmp_path, capsys):
    """The other half. Nothing has ever made this command produce a pin, so the success print — the
    thing a caller parses — was as untested as the refusal."""
    import dataclasses

    from dastlib.registry import targets as targets_mod

    checkout = _repo(tmp_path, "probe", synced=True)
    spec = targets_mod.TargetSpec.from_mapping(
        {
            "name": "probe-target",
            "description": "d",
            "component_type": "api-backend",
            "product_family": "probe",
            "environments": {
                "default_tier": "test", "test": {"addresses": {"app": "https://test.invalid"}, "rules": "full"},
            },
            "source_pin": [{"method": "branch-tip", "repo": "probe", "branch": "main"}],
            "assets": [{"id": "app", "required_checks": [{"id": "AUTH", "skill": "auth"}]}],
        }
    )
    runtime = _with_repo(
        dataclasses.replace(isolated_dast.load_runtime(), load_spec=lambda name: spec), "probe", checkout
    )
    args = Namespace(
        cmd="pin-source", target="probe-target", host="", branch="main", token_file="", no_checkout=True, fetch=False
    )

    isolated_dast.load_command("pin-source", runtime)(args)

    resolved = json.loads(capsys.readouterr().out)
    assert resolved["repo"] == "probe"
    assert len(resolved["commit"]) == 40


def test_resolve_stand_fails_closed_and_names_why_each_stand_lost(isolated_dast, capsys, monkeypatch):
    """Fail-closed is the point: an unresolvable STAND may never read as 'scan the default one'.

    Reached through a target that HAS a dynamic inventory and whose declared stands none match the
    trigger — which is what `StandSelectionError` is raised for. Driving an unknown target instead exits
    at the shared prologue and leaves this refusal, and the `{"resolved": false}` payload a caller reads,
    untested.

    The refusal also has to say WHY each candidate lost: `NO_ELIGIBLE_STAND` alone leaves an operator to
    guess whether the pool was empty, mislabelled, or every stand ahead of the ref they asked for. The
    stand here resolves a deployed commit and is then excluded by eligibility, so a real reason exists to
    report rather than an empty list.
    """
    import dataclasses

    from dastlib.registry import targets as targets_mod

    spec = targets_mod.TargetSpec.from_mapping(
        {
            "name": "probe-target",
            "description": "d",
            "component_type": "api-backend",
            "product_family": "probe",
            "environments": {
                "default_tier": "test",
                "test": {"addresses": {"app": "https://{stand}.invalid"}, "rules": "full", "stands": ["qa-shared"]},
            },
            "assets": [{"id": "app", "required_checks": [{"id": "AUTH", "skill": "auth"}]}],
            "sources": [{"repo": "probe", "path": ".", "role": "backend"}],
            "source_pin": [{"method": "branch-tip", "repo": "probe", "branch": "main"}],
            "integration": {
                "enabled": False,
                "autonomous": {
                    "enabled": True,
                    "inventory": {
                        "source": "dynamic",
                        "dynamic": {"tier": "test", "resolver": "deployed-stands", "commit_repo": "probe"},
                    },
                    # The stand carries no `autonomous: approved` label, so eligibility filters the pool
                    # to nothing and the resolver has no candidate to rank — the state that fails closed.
                    "eligibility": {"required_labels": {"autonomous": "approved"}, "denied_labels": {}},
                },
            },
        }
    )
    from dastlib import source_pin as source_pin_mod

    runtime = dataclasses.replace(isolated_dast.load_runtime(), load_spec=lambda name: spec)
    monkeypatch.setattr(
        source_pin_mod, "resolve_source_pin",
        lambda *_args, **_kwargs: source_pin_mod.SourcePinResult(
            target="probe-target", repo="probe", commit="a" * 40,
            method=source_pin_mod.SourcePinMethod.BRANCH_TIP,
        ))
    args = Namespace(
        cmd="resolve-stand", target="probe-target", ref="main", type="GIT_BRANCH", repo="probe", token_file=""
    )

    with pytest.raises(SystemExit) as refusal:
        isolated_dast.load_command("resolve-stand", runtime)(args)

    assert refusal.value.code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["resolved"] is False
    assert payload["reason"], "a refusal with no reason tells a caller nothing about why it fails closed"
    assert payload["excluded_stands"] == [
        {
            "stand_id": "qa-shared",
            "code": "MISSING_SAFETY_LABEL",
            "detail": "required label autonomous=approved is missing",
        }
    ]


ACME_SPEC = """\
name: acme
description: Synthetic target for the command rows below.
component_type: spa-frontend
product_family: acme
environments:
  default_tier: prod
  prod: {rules: read-only, addresses: {web: "https://acme.example.test"}}
auth:
  methods:
    - {id: form-login, type: form}
  accounts:
    - {ref: acme-user, role: "standard user"}
schema_urls: {}
assets:
  - id: web
    required_checks:
      - {id: AUTHN, skill: auth, scope: "login/session handling"}
      - {id: AUTHZ, skill: idor, scope: "object access across users"}
"""
ACME_RUN = "2026-08-20_prod_deep_acme"


def _armed_acme(isolated_dast, run_id=ACME_RUN):
    """`acme` armed as an operator arms it, with its history database initialised."""
    isolated_dast.run("init")
    isolated_dast.add_target("acme", ACME_SPEC)
    return isolated_dast.arm(run_id, "acme")


def _log(isolated_dast, run_id, command, output=""):
    """One command row appended through the activity trail's own writer."""
    from dastlib.run import activity_writer

    result = activity_writer.append(
        str(isolated_dast.history_dir / "runs"),
        run_id,
        activity_writer.ActivityRow(
            ts="2026-08-20T10:00:00Z", agent="main", command=command, exit_code=0, output=output),
        evidence_text=f"$ {command}\n\n{output}",
    )
    assert result.appended
    return result.seq


def test_subagent_canary_exits_3_when_the_token_never_reached_the_activity_log(isolated_dast, capsys):
    """Exit 3 is what aborts the fan-out. Without it every subagent's verdicts audit UNVERIFIED and the
    run only discovers it at the audit, after the work is done."""
    run_id = ACME_RUN
    _armed_acme(isolated_dast)
    _log(isolated_dast, run_id, "echo some-other-command")

    with pytest.raises(SystemExit) as refusal:
        isolated_dast.load_command("subagent-canary")(
            Namespace(cmd="subagent-canary", run_id=run_id, token="a-token-no-subagent-echoed")
        )

    assert refusal.value.code == 3
    assert "SUBAGENT-CANARY FAIL" in capsys.readouterr().out


def test_subagent_canary_returns_when_the_token_is_in_the_log(isolated_dast, capsys):
    """The other half — the check may not refuse a run whose logging is working."""
    run_id = ACME_RUN
    _armed_acme(isolated_dast)
    _log(isolated_dast, run_id, "echo probe-canary-token", "probe-canary-token")
    runtime = isolated_dast.load_runtime()

    isolated_dast.load_command("subagent-canary", runtime)(
        Namespace(cmd="subagent-canary", run_id=run_id, token="probe-canary-token")
    )

    assert "SUBAGENT-CANARY OK" in capsys.readouterr().out


def _run_with_policy(isolated_dast, run_id, policy, assumed=()):
    """A run folder whose integration context carries exactly `policy`, `assumed` of it from the schema."""
    from dastlib import run_folder

    runs_dir = isolated_dast.history_dir / "runs"
    (runs_dir / run_id).mkdir(parents=True)
    Path(run_folder.integration_context_file(str(runs_dir), run_id)).write_text(
        json.dumps({"autonomous_policy": policy, "autonomous_policy_assumed": list(assumed)}), encoding="utf-8"
    )
    # A policy is what an ADAPTER registers, and every creation path that registers one writes the
    # launch record naming itself in the same step, so a policy without one addresses no real run.
    launch = Path(run_folder.workflow_launch_file(str(runs_dir), run_id))
    launch.parent.mkdir(parents=True, exist_ok=True)
    launch.write_text(json.dumps({"mode": "unattended"}), encoding="utf-8")
    launch_spec = Path(run_folder.workflow_launch_spec_file(str(runs_dir), run_id))
    launch_spec.parent.mkdir(parents=True, exist_ok=True)
    launch_spec.write_text(json.dumps({"name": "estate", "scenario_type": "network"}), encoding="utf-8")
    return runs_dir


def test_gate_degraded_exits_non_zero_when_nothing_registered_authorises_the_degrade(isolated_dast):
    """The status is the whole refusal. `gate-degraded` is what records a degradation, raises its metric and
    publishes the `[WARN] gate degraded` line, so a run that reads exit 0 proceeds with a degrade that is
    neither authorised nor published.

    Driven through the CLI, because a refusal signalled by a returned code becomes a status only there.
    Reached through a policy omitting the gate's key — what an integrator registered before that key
    existed delivers.
    """
    from dastlib import run_folder

    run_id = "b" * 32
    runs_dir = _run_with_policy(isolated_dast, run_id, {"aws_session": {"on_unavailable": "fail"}})

    result = isolated_dast.run(
        "gate-degraded",
        run_id,
        "--gate",
        "network:route53-asset-source-login",
        "--detail",
        "no session for the profile",
        check=False,
    )

    assert result.returncode == 4, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    assert "degrades only on" in result.stderr
    assert not Path(run_folder.run_state_file(str(runs_dir), run_id)).exists(), (
        "the refusal recorded the degradation it refused"
    )


def test_gate_degraded_exits_zero_when_the_registered_policy_answers_with_the_degrade(isolated_dast):
    """The other half: an AUTHORISED degrade stays exit 0. Were a zero return a status too, every perimeter
    run whose Route53 source is legitimately skipped would end `error` instead of testing the pool its other
    sources built."""
    from dastlib import run_folder

    run_id = "c" * 32
    runs_dir = _run_with_policy(isolated_dast, run_id, {"aws_asset_source": {"on_unavailable": "skip-source"}})

    result = isolated_dast.run(
        "gate-degraded",
        run_id,
        "--gate",
        "network:route53-asset-source-login",
        "--detail",
        "no session for the profile",
        check=False,
    )

    assert result.returncode == 0, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    recorded = json.loads(Path(run_folder.run_state_file(str(runs_dir), run_id)).read_text(encoding="utf-8"))
    assert [row["gate"] for row in recorded["degradations"]] == ["network:route53-asset-source-login"]
    assert recorded["degradations"][0]["answer_source"] == "registered"


def test_a_gate_that_cannot_be_degraded_exits_differently_from_one_nothing_authorised(isolated_dast):
    """The two refusals ask the caller for opposite things — end the run, or fix the call and re-issue — so
    an unattended run has to tell them apart from the status alone, never by reading the message."""
    refusals = [
        ("no-such-gate", "this run declares"),
        # Declared, engine-enforced, and carrying no degrade value — the likelier mistake than a typo.
        ("network:external-vantage-before-scoping", "declares no degrade value"),
    ]
    for index, (gate, reason) in enumerate(refusals, start=1):
        run_id = str(index) * 32
        _run_with_policy(isolated_dast, run_id, {"aws_asset_source": {"on_unavailable": "skip-source"}})

        result = isolated_dast.run("gate-degraded", run_id, "--gate", gate, check=False)

        assert result.returncode == 3, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        assert reason in result.stderr


def test_a_degradation_records_that_the_engine_supplied_the_answer_the_integrator_never_did(isolated_dast):
    """Admission answers what an old registration omits, so this run degrades instead of ending — and the
    record says the authority was the schema, not the integrator, which is the whole difference."""
    from dastlib import run_folder

    run_id = "d" * 32
    runs_dir = _run_with_policy(
        isolated_dast,
        run_id,
        {"aws_asset_source": {"on_unavailable": "skip-source"}},
        assumed=[["aws_asset_source", "on_unavailable"]],
    )

    result = isolated_dast.run(
        "gate-degraded",
        run_id,
        "--gate",
        "network:route53-asset-source-login",
        "--detail",
        "no session for the profile",
        check=False,
    )

    assert result.returncode == 0, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    recorded = json.loads(Path(run_folder.run_state_file(str(runs_dir), run_id)).read_text(encoding="utf-8"))
    assert recorded["degradations"][0]["answer_source"] == "schema-default"


def test_the_diff_row_renders_a_comparison_between_the_two_runs_it_names(isolated_dast, capsys):
    """The other half of the pair this block found: `diff` reached its module through the row.

    `changeset` got a case when the defect surfaced; `diff`'s only driver was a test gated on an external
    checkout, so on any machine without it the row was executed by nothing.
    """
    _armed_acme(isolated_dast, "2026-08-19_prod_deep_acme")
    isolated_dast.arm(ACME_RUN, "acme")
    capsys.readouterr()

    isolated_dast.load_command("diff")(Namespace(cmd="diff", runA="2026-08-19_prod_deep_acme", runB=ACME_RUN))

    # The TARGET is read out of the run folder, so it is what fails if the row hands the command a
    # directory that is not where runs live — the run ids alone render either way.
    assert capsys.readouterr().out.startswith(
        f"=== change intelligence: 2026-08-19_prod_deep_acme -> {ACME_RUN} [acme] ==="
    )


def test_the_reset_row_supplies_the_dashboard_callback_the_command_cannot_resolve(isolated_dast, capsys):
    """`reset` rebuilds the dashboard after wiping, and only the row knows how.

    The module's own tests call `cmd_reset` with a `dashboard` they pass themselves, so the row's argument
    is executed by nothing else. A row omitting it raises `TypeError` mid-wipe, after the runs are gone.
    """
    _armed_acme(isolated_dast)
    assert list((isolated_dast.history_dir / "runs").iterdir())

    isolated_dast.load_command("reset")(Namespace(cmd="reset", yes=True, keep_reports=True))

    assert not list((isolated_dast.history_dir / "runs").iterdir()), "reset left run directories behind"
    assert "RESET complete" in capsys.readouterr().out


def test_the_restore_row_hands_the_command_the_settings_it_resolved(isolated_dast, monkeypatch, capsys):
    """`restore` reads the durable repository out of the settings the row passes it.

    Driven with restic reporting an empty repository, which is the branch a fresh installation takes. What
    it holds is the row's `settings=`: hand the command a different resolution and it looks for a
    repository nobody configured, which reads as a durability failure rather than as a fresh install.
    """
    import dataclasses

    monkeypatch.setattr(sync_runtime_mod.shutil, "which", lambda name: "/usr/bin/restic" if name == "restic" else None)
    password_file = isolated_dast.root / "restic-password"
    password_file.write_text("test-only-password\n", encoding="utf-8")
    runtime = dataclasses.replace(
        isolated_dast.load_runtime(),
        settings=dataclasses.replace(
            isolated_dast.load_runtime().settings,
            backup_repo="rclone:remote:probe",
            backup_password_file=str(password_file),
            backup_transport_args="",
            backup_transport_timeout="",
        ),
    )
    repositories = []

    def fake_run(cmd, **kwargs):
        repositories.append(kwargs["env"]["RESTIC_REPOSITORY"])
        return Namespace(returncode=0, stdout="[]", stderr="")

    monkeypatch.setattr(sync_runtime_mod.subprocess, "run", fake_run)

    isolated_dast.load_command("restore", runtime)(Namespace(cmd="restore", force=False, run="", hydrate_run=""))

    assert "nothing to restore" in capsys.readouterr().out
    # The repository the case configured, not one resolved from anywhere else: that value travels only
    # on the `settings` the row passes, so a row resolving its own would reach a different store.
    assert set(repositories) == {"rclone:remote:probe"}


def test_the_top_level_help_carries_the_one_subcommand_description_that_declares_one(isolated_dast):
    """A row's `help` is what argparse prints beside its name, and `verify-backup` is the one that has one.

    Without a field for it the row type silently drops the text: the parser still builds, every command
    still dispatches, and the only per-subcommand description in `dast --help` disappears. Nothing else
    in the suite reads that screen.
    """
    from dastlib.cli import registry as cli_registry_mod

    screen = cli_registry_mod.build_parser().format_help()

    assert "check the durable repository against its own hashes" in screen


def test_a_required_flag_is_named_on_the_screen_that_teaches_the_command():
    """A required argument hidden from `--help` makes every first invocation fail on a flag the screen
    does not mention, which the caller then has to learn from the error. The driver-authority lease is a
    deliberate control; keeping it secret from its own help text is not part of it.

    Read off the screen the CLI prints, rather than out of the parser object: what a caller is taught is
    the rendered text, and a help string that argparse suppresses is still present on the action.
    """
    import subprocess
    import sys

    from tests.conftest import DAST_ENGINE_SCRIPT, REPO_ROOT

    for command in ("workflow-finalize", "workflow-terminal-issue"):
        screen = subprocess.run(
            [sys.executable, str(DAST_ENGINE_SCRIPT), command, "--help"],
            cwd=REPO_ROOT, capture_output=True, text=True, check=True,
        ).stdout

        assert "--authority-fd" in screen, f"{command} hides a flag it requires"
        assert "driver-authority lease" in screen, f"{command} names the flag without saying what it is"


def test_the_cli_creates_a_store_directory_the_shared_group_can_write(isolated_dast):
    """The umask the entry point sets, asserted on a directory it created rather than read out of a config.

    The runtime tree is one store for four writers — this CLI, the gateway container, the board and the
    host runner — sharing it through a group. The three services set their umask in their own launch
    layer; the CLI runs under the operator's login shell, which no deployment can reach, so the entry
    point is the only place that covers the fourth. Under the default 022 a directory this command
    creates comes out `drwxr-xr-x`: the group can enter it and cannot write in it, so the next
    cross-writer file lands nowhere. This asserts the mode the directory actually gets.
    """
    import os
    import shutil
    import stat

    shutil.rmtree(isolated_dast.reports_dir)

    isolated_dast.run("init")

    mode = stat.S_IMODE(os.stat(isolated_dast.reports_dir).st_mode)
    assert mode & stat.S_IWGRP, f"the report tree was created {oct(mode)} — the shared group cannot write it"
    assert not mode & stat.S_IROTH, f"the report tree was created {oct(mode)} — readable outside the group"


def test_targets_list_names_each_target_with_its_component_type(isolated_dast):
    """The first line of the orchestrator contract is `targets list`, and it is the action that reads
    every spec on disk. A loader change that answers `None` for a valid spec turns the listing into a
    column of `?` and still exits 0, so the exit code cannot be what holds it."""
    isolated_dast.add_target("adminui", _ADMINUI_SPEC)

    result = isolated_dast.run("targets", "list")

    assert "adminui" in result.stdout
    assert "?" not in result.stdout, f"a spec failed to load and the listing said so only with '?':\n{result.stdout}"


def test_the_backfill_decisions_row_writes_into_the_run_the_runtime_names(isolated_dast, capsys):
    """The row is the only thing that decides which run tree and which store the backfill reads and writes.

    It supplies three resolved values — the runs directory, the report tree and the store handle — and the
    command's own tests supply them themselves, so a row naming the wrong tree writes a run's decision
    traces where nothing looks for them and still prints a count.
    """
    from dastlib import run_folder
    from dastlib.domain import analysis_models as analysis_models_mod
    from dastlib.domain.check_result_models import RecordedCheckResults

    run_id = ACME_RUN
    _armed_acme(isolated_dast)
    seq = _log(isolated_dast, run_id, "curl -ks https://acme.example.test/login", "HTTP/1.1 200 OK")
    isolated_dast.run(
        "check", "--run-id", run_id, "--target", "https://acme.example.test", "--item", "AUTHN: login handling",
        "--check-id", "AUTHN", "--status", "safe", "--reasoning", "the session rotates on login",
        "--evidence-seqs", str(seq),
    )
    isolated_dast.run("reindex")
    runtime = isolated_dast.load_runtime()

    isolated_dast.load_command("backfill-decisions", runtime)(
        Namespace(cmd="backfill-decisions", run_id=run_id, from_reasoning=False)
    )

    assert "backfill-decisions" in capsys.readouterr().out
    [verdict] = RecordedCheckResults.from_list(
        json.loads(Path(run_folder.check_results_file(runtime.layout.runs_dir, run_id)).read_text())
    ).rows
    traces = analysis_models_mod.DecisionTraceSet.from_dict(
        json.loads(Path(run_folder.decisions_file(runtime.layout.runs_dir, run_id)).read_text(encoding="utf-8"))
    )
    trace = traces.get(verdict.identity)
    assert trace is not None, "the row wrote no trace for the verdict into the run the runtime names"
    assert [step.seq for step in trace.flow] == [seq]


def test_the_backfill_decisions_row_resolves_the_spec_a_trace_needs_to_cite_a_probe(isolated_dast, capsys):
    """The row also supplies the spec and the workspace, and only a network target shows whether it did.

    A trace cites the probes the audit credited, and which probes those are comes from the run's scenario. On a
    target that places no assets both answers are empty, so a row that stopped passing the spec would look
    correct there. Here the verdict's own recorder is a shell loop the log never spells out, so the trace has
    exactly one way to reach a seq — through the resolved spec — and citing nothing is what a silent revert
    looks like.
    """
    from dastlib import run_folder
    from dastlib.domain import analysis_models as analysis_models_mod

    # The audit fixture and its verdict row, which this case drives through a different entry point.
    from tests.conftest import result_identity
    from tests.unit.test_audit_runtime import _vuln_check, _write_run_fixture

    run_id = "spec-wired-run"
    isolated_dast.run("init")
    _write_run_fixture(
        isolated_dast,
        run_id,
        target_name="estate",
        network_assets=["alias.example.invalid"],
        check_results=[
            dict(
                _vuln_check("NET-alias-example-invalid: alias exposure", target="alias.example.invalid"),
                reasoning="The alias answers on 443 with the shared listener's response.",
            )
        ],
        activity_rows=[
            {
                "seq": 4,
                "ts": "2026-06-30T12:00:40",
                "tool": "Bash",
                "agent": "agent-1",
                "command": "curl -ks https://alias.example.invalid/ -o /dev/null",
                "exit_code": 0,
                "out_bytes": 3,
                "out_sha1": "aaaabbbbcccc",
                "evidence_file": "evidence/auto/0004.txt",
            },
            {
                "seq": 5,
                "ts": "2026-06-30T12:00:50",
                "tool": "Bash",
                "agent": "recorder-with-no-probes",
                "command": (
                    "for h in alias.example.invalid; do\n"
                    '  dast check --target "$h" --item "NET-${h%%.*}-alias: alias exposure" --status vuln\n'
                    "done"
                ),
                "exit_code": 0,
                "out_bytes": 1,
                "out_sha1": "ddddeeeeffff",
                "evidence_file": "evidence/auto/0005.txt",
            },
        ],
    )
    isolated_dast.run("reindex")
    runtime = isolated_dast.load_runtime()

    isolated_dast.load_command("backfill-decisions", runtime)(
        Namespace(cmd="backfill-decisions", run_id=run_id, from_reasoning=True)
    )
    capsys.readouterr()

    traces = analysis_models_mod.DecisionTraceSet.from_dict(
        json.loads(Path(run_folder.decisions_file(runtime.layout.runs_dir, run_id)).read_text(encoding="utf-8"))
    )
    trace = traces.get(result_identity(
        _vuln_check("NET-alias-example-invalid: alias exposure", target="alias.example.invalid")
    ))
    assert trace is not None
    assert [step.seq for step in trace.flow] == [4]


def test_the_retract_finding_row_reaches_the_report_tree_the_runtime_names(isolated_dast, capsys):
    """`retract-finding` matches a substring against the REPORT tree and records the retraction in the
    store. Both addresses come from the row; the command's own tests pass them by hand."""
    isolated_dast.run("init")
    report = isolated_dast.reports_dir / "probe-program" / "2026-06-22_qa_light_a-probe-finding.html"
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text("<html>a published finding</html>", encoding="utf-8")

    isolated_dast.load_command("retract-finding")(
        Namespace(cmd="retract-finding", report="a-probe-finding", reason="probe", run_id="", all=False)
    )

    assert "a-probe-finding" in capsys.readouterr().out
    # Recorded in the store the row supplied, not only printed: the board reads this table to stop
    # presenting the report as live.
    assert isolated_dast.db_rows("SELECT reason FROM retracted_findings") == [("probe",)]


def test_the_reconcile_row_reads_the_run_directory_the_runtime_names(isolated_dast, capsys):
    """`reconcile` re-reads a run's recorded verdicts against its activity trail. The row supplies the
    runs directory and the store handle, and pointing it elsewhere makes the reconciliation silently
    find nothing to reconcile."""
    run_id = ACME_RUN
    _armed_acme(isolated_dast)
    _log(isolated_dast, run_id, "curl -ks https://acme.example.test/")
    _log(isolated_dast, run_id, "curl -ks https://acme.example.test/login")
    isolated_dast.run("reindex")
    capsys.readouterr()

    isolated_dast.load_command("reconcile")(Namespace(cmd="reconcile", run_id=run_id))

    # The logger count comes from the STORE the row supplies, which indexed the two rows logged above. A
    # row handing over a different store answers `logger=0` and then calls the reconciliation OK, which is
    # the silent pass this holds against. The run registers no transcript, so `n/a` is the honest answer.
    printed = capsys.readouterr().out
    assert f"reconcile {run_id}: logger=2, transcript=n/a" in printed, printed


def test_the_list_inconclusive_candidates_row_prints_the_runs_candidate(isolated_dast, capsys):
    """The public command reads the indexed run selected by its registry row and returns its work item."""
    run_id = ACME_RUN
    _armed_acme(isolated_dast)
    for check_id, item, reasoning in (
        ("AUTHN", "AUTHN: session survives logout", "the old cookie still answered once; not reproduced"),
        ("AUTHZ", "AUTHZ: foreign order read", ""),
    ):
        isolated_dast.run(
            "check", "--run-id", run_id, "--target", "https://acme.example.test", "--item", item,
            "--check-id", check_id, "--status", "inconclusive", "--reasoning", reasoning,
        )
    isolated_dast.run("reindex")
    capsys.readouterr()

    isolated_dast.load_command("list-inconclusive-candidates")(
        Namespace(cmd="list-inconclusive-candidates", run_id=run_id, all=True)
    )

    # Only the inconclusive row that carries reasoning owes a report.
    candidates = json.loads(capsys.readouterr().out)
    assert [(row["target"], row["item"], row["check_id"]) for row in candidates] == [
        ("https://acme.example.test", "AUTHN: session survives logout", "AUTHN"),
    ]


def test_the_dashboard_row_renders_into_the_tree_the_runtime_names(isolated_dast, capsys):
    """`dashboard` takes its settings POSITIONALLY on this row, which is the one shape a keyword rename
    would not catch, and it decides which tree the index page is written into."""
    isolated_dast.run("init")

    isolated_dast.load_command("dashboard")(Namespace(cmd="dashboard"))

    printed = capsys.readouterr().out
    assert "dashboard ->" in printed
    assert (isolated_dast.history_dir / "index.html").exists(), "the row rendered into another tree"


def test_decision_returns_one_trace_and_refuses_an_item_it_has_no_trace_for(isolated_dast):
    """`dast decision` is what a report writer reads a decision trace through, so the two ends have to
    agree on the key: `set-decision` writes `<target>|<item>`, and a reader deriving that separately turns
    into "no trace" for a trace that exists the day either side normalises a host the other does not. The
    miss is the ordinary case for an `inconclusive` row — no trace is recorded for one — so exit 3 and what
    it names are part of the contract, not an error path."""
    import json as _json

    isolated_dast.run("init")
    run_id = "2026-08-19_qa_deep_acme-backend"
    (isolated_dast.history_dir / "runs" / run_id).mkdir(parents=True)
    isolated_dast.run(
        "set-decision",
        run_id,
        "--item",
        "anonymous upload",
        "--target",
        "app.example.com",
        "--verdict",
        "vuln",
        "--summary",
        "s",
        "--conclusion",
        "c",
        "--flow",
        "7:the probe returned 200",
    )
    isolated_dast.run(
        "set-decision",
        run_id,
        "--item",
        "estate-wide posture gap",
        "--verdict",
        "vuln",
        "--summary",
        "s2",
        "--conclusion",
        "c2",
        "--flow",
        "8:why",
    )

    hit = isolated_dast.run("decision", run_id, "--item", "anonymous upload", "--target", "app.example.com")
    payload = _json.loads(hit.stdout)
    assert payload["conclusion"] == "c"
    assert [step["seq"] for step in payload["flow"]] == [7]

    # A trace recorded without a target is addressed by the bare item, through the same command.
    untargeted = _json.loads(isolated_dast.run("decision", run_id, "--item", "estate-wide posture gap").stdout)
    assert untargeted["conclusion"] == "c2"

    # And it answers the shape the report writer's contract actually mandates — item AND target on every
    # call. An estate-wide finding's trace names no target, so without the broader retry the writer's own
    # call misses and it ships a finding with an empty evidence trail.
    as_the_writer_asks = _json.loads(
        isolated_dast.run("decision", run_id, "--item", "estate-wide posture gap", "--target", "app.example.com").stdout
    )
    assert as_the_writer_asks["conclusion"] == "c2"
    assert as_the_writer_asks["key"] == "estate-wide posture gap"

    missing = isolated_dast.run(
        "decision", run_id, "--item", "no trace was recorded for this one", "--target", "app.example.com", check=False
    )
    assert missing.returncode == 3
    # And it names what IS on that asset, so a wrong spelling is corrected without opening the artifact.
    assert "anonymous upload" in missing.stderr

    # A run id naming no run is the one thing that is a failed step: a writer spawned with the wrong one
    # would otherwise read the ordinary "carry on" and ship a report with an empty evidence trail.
    wrong_run = isolated_dast.run(
        "decision", "2026-08-19_qa_deep_no-such-run", "--item", "anonymous upload", check=False
    )
    assert wrong_run.returncode == 4

    # But a real run that confirmed no `vuln` records no traces at all, and that run is exactly the one
    # still owing inconclusive reports. Its writers must carry on, not halt — so this is a 3, not a 4.
    quiet_run = "2026-08-19_qa_deep_estate"
    (isolated_dast.history_dir / "runs" / quiet_run).mkdir(parents=True)
    isolated_dast.run("state-set", quiet_run, "--phase", "8")
    no_traces = isolated_dast.run(
        "decision", quiet_run, "--item", "anonymous upload", "--target", "app.example.com", check=False
    )
    assert no_traces.returncode == 3, no_traces.stderr


def test_the_cli_refuses_to_run_as_root_in_a_tree_another_account_owns(isolated_dast, monkeypatch):
    """Refuse privileged writes into another account's runtime tree.

    Root-owned private directories can prevent the runtime owner from backing up its tree.
    The refusal prevents creating that inaccessible state.

    Driven in-process because a test process is neither root nor able to give its tree away: the two facts
    the guard reads are substituted and nothing else is. Substituting the owner as well as the euid is what
    makes the case hold wherever the suite runs — under a root CI image the fixture's own tree is uid 0,
    which is the one tree the guard deliberately allows.
    """
    import dast_engine

    isolated_dast.export_env(monkeypatch)

    asked_about = []

    def owned_by_another(history_dir):
        asked_about.append(history_dir)
        return 4242

    monkeypatch.setattr(dast_engine.os, "geteuid", lambda: 0)
    monkeypatch.setattr(dast_engine, "_tree_owner", owned_by_another)
    with pytest.raises(SystemExit) as refusal:
        dast_engine.main(["targets", "list"])
    # The literal, not the constant: the point of the code is that no other refusal in the engine and no
    # contract reads it, which asserting the constant against itself cannot hold.
    assert refusal.value.code == 6
    # And the tree it asked about is the runtime tree, not some other path the layout also resolves.
    assert asked_about == [isolated_dast.env["DAST_HIST"]]

    # And it is the privilege that is refused, not the command: the same call as the tree's own account runs.
    monkeypatch.setattr(dast_engine.os, "geteuid", lambda: 4242)
    dast_engine.main(["targets", "list"])

    # A tree root itself owns is shared with nobody, so root runs there — which is also what keeps a
    # root-image CI run working.
    monkeypatch.setattr(dast_engine.os, "geteuid", lambda: 0)
    monkeypatch.setattr(dast_engine, "_tree_owner", lambda _history_dir: 0)
    dast_engine.main(["targets", "list"])


def _run_with_channel(isolated_dast, run_id, job_id, channel):
    """A run whose job `job_id` has exactly `channel`, or no channel at all when it is None."""
    from dastlib import oob as oob_mod

    runs_dir = isolated_dast.history_dir / "runs"
    (runs_dir / run_id).mkdir(parents=True, exist_ok=True)
    if channel is not None:
        path = Path(oob_mod.channel_file(oob_mod.ChannelAddress(str(runs_dir), run_id, job_id)))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(channel), encoding="utf-8")
    return runs_dir


_JOB = "row-floor-SSRF-1"
_BOUND_CHANNEL = {
    "domain": "abc123def456ghi789jkl.oast.example",
    "correlation_id": "abc123def456ghi789jk",
    "bound_at": "2026-09-10T09:00:00",
    "status": "bound",
    "detail": "registered",
}


def _oob(isolated_dast, runtime, action, run_id, job=_JOB):
    return isolated_dast.load_command("oob", runtime)(
        Namespace(cmd="oob", action=action, run_id=run_id, job=job, seconds=0))


def test_oob_poll_exits_3_when_the_channel_is_up_and_no_callback_arrived(isolated_dast, monkeypatch, capsys):
    """3 and 4 are different answers a blind check gates on: 3 is evidence about the TARGET — it did not
    call back — while 4 means nothing was tested. Sharing one code turns an untested claim into a `safe`.
    """
    from dastlib import oob as oob_mod

    run_id = "2026-06-22_qa_light"
    _run_with_channel(isolated_dast, run_id, _JOB, _BOUND_CHANNEL)
    runtime = isolated_dast.load_runtime()
    monkeypatch.setattr(
        oob_mod, "poll", lambda *_a, **_k: oob_mod.Interactions(rows=(), unreadable=0))

    status = _oob(isolated_dast, runtime, "poll", run_id)

    assert status == 3
    assert "0 interaction(s)" in capsys.readouterr().out


def test_oob_poll_exits_4_when_this_job_has_no_usable_channel(isolated_dast, capsys):
    """The job never registered one, so an empty answer would be read as "the target did not call back"."""
    run_id = "2026-06-22_qa_light"
    _run_with_channel(isolated_dast, run_id, _JOB, None)
    runtime = isolated_dast.load_runtime()

    status = _oob(isolated_dast, runtime, "poll", run_id)

    assert status == 4
    assert "unbound" in capsys.readouterr().err


def test_oob_records_the_visit_even_when_it_refuses_so_a_blind_safe_can_be_caught(isolated_dast):
    """Going to the channel is what marks a claim blind, and the refusal case is the one that matters.

    A job told its channel is unusable is exactly the job whose `safe` the result validator must reject;
    if the visit were recorded only on success, that job would look like one that never needed a
    callback and its untested `safe` would stand.
    """
    from dastlib import oob as oob_mod

    run_id = "2026-06-22_qa_light"
    runs_dir = _run_with_channel(isolated_dast, run_id, _JOB, None)
    runtime = isolated_dast.load_runtime()

    assert _oob(isolated_dast, runtime, "poll", run_id) == 4
    assert oob_mod.reached(oob_mod.ChannelAddress(str(runs_dir), run_id, _JOB))
    assert not oob_mod.reached(oob_mod.ChannelAddress(str(runs_dir), run_id, "row-floor-XSS-2"))

    # A mistyped run id is answered, not filed: it must not leave a run folder behind for a run that
    # does not exist, which the history index would then have to explain.
    assert _oob(isolated_dast, runtime, "poll", "2026-06-22_qa_lite") == 4
    assert not (runs_dir / "2026-06-22_qa_lite").exists()


@pytest.mark.parametrize("stored", [{}, {"oob": {"token": "filed under another field"}}])
def test_oob_poll_without_the_declared_server_token_is_an_untested_claim(
        isolated_dast, monkeypatch, tmp_path, capsys, stored):
    """Polling without the token would fail for a reason the server's answer does not name."""
    from dastlib import oob as oob_mod

    run_id = "2026-06-22_qa_light"
    runs_dir = _run_with_channel(isolated_dast, run_id, _JOB, _BOUND_CHANNEL)
    store = tmp_path / "creds.json"
    store.write_text(json.dumps(stored))
    store.chmod(0o600)
    isolated_dast.overlay_org(oob={"token_ref": "oob"}, creds_path=str(store))
    isolated_dast.export_env(monkeypatch)
    runtime = isolated_dast.load_runtime()

    assert _oob(isolated_dast, runtime, "poll", run_id) == 4
    assert "the credentials store" in capsys.readouterr().err
    assert oob_mod.refused(oob_mod.ChannelAddress(str(runs_dir), run_id, _JOB))
    # What only reads this host's record needs no token: a check still finds what already arrived.
    capsys.readouterr()
    assert not _oob(isolated_dast, runtime, "status", run_id)
    assert json.loads(capsys.readouterr().out)["status"] == "bound"


def test_oob_poll_exits_zero_and_names_what_arrived_without_reprinting_the_bodies(
        isolated_dast, monkeypatch, capsys):
    """A poll answers with everything the channel ever saw, and a body carries what the payload
    exfiltrated — so the answer cites the interaction and points at the file."""
    from dastlib import oob as oob_mod

    run_id = "2026-06-22_qa_light"
    _run_with_channel(isolated_dast, run_id, _JOB, _BOUND_CHANNEL)
    runtime = isolated_dast.load_runtime()
    arrived = ({"protocol": "dns", "full-id": f"akia.{_JOB.lower()}.abc", "remote-address": "203.0.113.7",
                "timestamp": "t", "raw-request": "GET /?d=secret HTTP/1.1"},)
    monkeypatch.setattr(
        oob_mod, "poll", lambda *_a, **_k: oob_mod.Interactions(rows=arrived, unreadable=0))

    status = _oob(isolated_dast, runtime, "poll", run_id)

    printed = capsys.readouterr().out
    assert status is None
    assert "1 interaction(s)" in printed
    # The whole path: a check opens the file without knowing how a run folder is laid out.
    address = oob_mod.ChannelAddress(str(isolated_dast.history_dir / "runs"), run_id, _JOB)
    assert f"records in {oob_mod.interactions_file(address)}\n" in printed
    assert "akia." in printed
    assert "secret" not in printed


def test_oob_poll_says_when_a_captured_line_could_not_be_read(isolated_dast, monkeypatch, capsys):
    """An unreadable line is neither "arrived" nor "did not arrive", and this command exists to keep
    those two apart."""
    from dastlib import oob as oob_mod

    run_id = "2026-06-22_qa_light"
    _run_with_channel(isolated_dast, run_id, _JOB, _BOUND_CHANNEL)
    runtime = isolated_dast.load_runtime()
    monkeypatch.setattr(
        oob_mod, "poll", lambda *_a, **_k: oob_mod.Interactions(rows=(), unreadable=2))

    status = _oob(isolated_dast, runtime, "poll", run_id)

    assert status == 3
    assert "2 captured line(s) could not be parsed" in capsys.readouterr().err


def test_oob_host_refuses_with_4_and_names_why_rather_than_printing_an_empty_host(isolated_dast, capsys):
    """An empty host substituted into a payload sends the callback nowhere, silently."""
    run_id = "2026-06-22_qa_light"
    _run_with_channel(isolated_dast, run_id, _JOB, dict(
        _BOUND_CHANNEL, status="unavailable", domain="", detail="the client printed no payload domain"))
    runtime = isolated_dast.load_runtime()

    status = _oob(isolated_dast, runtime, "host", run_id)

    captured = capsys.readouterr()
    assert status == 4
    assert captured.out == ""
    assert "the client printed no payload domain" in captured.err


def test_oob_host_prints_the_job_host_when_the_channel_is_up(isolated_dast, capsys):
    run_id = "2026-06-22_qa_light"
    _run_with_channel(isolated_dast, run_id, _JOB, _BOUND_CHANNEL)
    runtime = isolated_dast.load_runtime()

    status = _oob(isolated_dast, runtime, "host", run_id)

    assert status is None
    assert capsys.readouterr().out.strip() == _BOUND_CHANNEL["domain"]


def test_oob_bind_reports_the_channel_it_registered_and_its_status(isolated_dast, capsys):
    """The autouse guard refuses the client, so this exercises the unavailable branch and its code."""
    run_id = "2026-06-22_qa_light"
    _run_with_channel(isolated_dast, run_id, _JOB, None)
    runtime = isolated_dast.load_runtime()

    status = _oob(isolated_dast, runtime, "bind", run_id)

    assert status == 4
    assert json.loads(capsys.readouterr().out)["status"] == "unavailable"


def test_a_check_reads_its_own_channel_without_naming_the_run_or_the_job(isolated_dast, monkeypatch, capsys):
    """The run this session was armed for and the one job working its target answer for both."""
    from dastlib import current_run
    from dastlib.domain.workflow_models import JobLedger, WorkflowJob

    run_id = "2026-06-22_qa_light"
    runs_dir = _run_with_channel(isolated_dast, run_id, _JOB, _BOUND_CHANNEL)
    ledger = Path(run_folder.workflow_jobs_file(str(runs_dir), run_id))
    ledger.parent.mkdir(parents=True, exist_ok=True)
    ledger.write_text(JobLedger(run_id=run_id, jobs=[
        WorkflowJob(job_id=_JOB, status="running", agent_contract="check"),
        WorkflowJob(job_id="report", status="running", agent_contract="report"),
    ]).model_dump_json(), encoding="utf-8")
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "check-session")
    current_run.write_session(str(isolated_dast.history_dir), run_id, session="check-session")

    assert _oob(isolated_dast, isolated_dast.load_runtime(), "host", "", job="") is None
    assert capsys.readouterr().out.strip() == _BOUND_CHANNEL["domain"]


@pytest.mark.parametrize("action", ["bind", "unstage"])
def test_a_host_action_never_guesses_its_run(isolated_dast, capsys, action):
    assert _oob(isolated_dast, isolated_dast.load_runtime(), action, "", job="") == 4
    assert "must name its run" in capsys.readouterr().err


def test_oob_refuses_an_action_when_no_job_is_working_the_target(isolated_dast, capsys):
    """A channel belongs to one job; without one there is nothing to answer for."""
    run_id = "2026-06-22_qa_light"
    _run_with_channel(isolated_dast, run_id, _JOB, _BOUND_CHANNEL)
    runtime = isolated_dast.load_runtime()

    status = _oob(isolated_dast, runtime, "status", run_id, job="")

    assert status == 4
    assert "Name it with --job" in capsys.readouterr().err


def test_oob_status_exits_4_on_an_unusable_channel_and_zero_on_a_usable_one(isolated_dast, capsys):
    """`status` is how a caller checks the channel without spending a poll; its code carries the answer."""
    run_id = "2026-06-22_qa_light"
    _run_with_channel(isolated_dast, run_id, _JOB, None)
    runtime = isolated_dast.load_runtime()

    refused = _oob(isolated_dast, runtime, "status", run_id)
    assert refused == 4
    assert json.loads(capsys.readouterr().out)["status"] == "unbound"

    _run_with_channel(isolated_dast, run_id, _JOB, _BOUND_CHANNEL)
    accepted = _oob(isolated_dast, runtime, "status", run_id)
    assert accepted is None
    assert json.loads(capsys.readouterr().out)["domain"] == _BOUND_CHANNEL["domain"]
