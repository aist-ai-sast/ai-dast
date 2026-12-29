"""Phase-9 skill growth is one workflow mechanic, independent of its launch adapter."""

import json
import subprocess
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
from dastlib import kernel
from dastlib.run import skill_landing, skill_updates
from git import Actor, Repo


def _project(tmp_path):
    project = tmp_path / "project"
    target = project / ".claude" / "commands" / "reference.md"
    target.parent.mkdir(parents=True)
    target.write_text("old\n", encoding="utf-8")
    run_dir = project / "dast" / "runtime" / "runs" / "run-1"
    (run_dir / "artifacts").mkdir(parents=True)
    (run_dir / "work").mkdir()
    (run_dir / "run-state.json").write_text(json.dumps({"audit_done": True}), encoding="utf-8")
    (run_dir / "check_results.json").write_text(
        json.dumps(
            [
                {"check_id": "C-1", "status": "vuln"},
            ]
        ),
        encoding="utf-8",
    )
    (run_dir / "work" / "jobs.json").write_text(
        json.dumps(
            {
                "version": 1,
                "run_id": "run-1",
                "jobs": [{"job_id": "phase-8-publish", "status": "completed"}],
            }
        ),
        encoding="utf-8",
    )
    for args in (
        ("init", "-q"),
        ("config", "user.email", "test@example.invalid"),
        ("config", "user.name", "DAST test"),
        ("add", "-A"),
        ("commit", "-qm", "base"),
    ):
        subprocess.run(["git", "-C", str(project), *args], check=True, capture_output=True)
    layout = SimpleNamespace(
        project_root=str(project),
        runs_dir=str(project / "dast" / "runtime" / "runs"),
        database_path=str(project / "dast" / "runtime" / "history.db"),
    )
    return project, target, layout


def _proposal(layout, proposals, *, audited=True):
    path = Path(layout.runs_dir) / "run-1" / "artifacts" / "skill-growth.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "run_id": "run-1",
                "proposals": proposals,
            }
        ),
        encoding="utf-8",
    )
    if audited:
        for proposal in proposals:
            _ruling(layout, proposal["path"], "accept")


def _ruling(layout, proposed_path, verdict, *, reason="audited", answering_attempt=1, replaces=""):
    """One ruling as the run holds it: the review's job in the ledger, handed out that many times, and the
    file that attempt answered. Both halves, because the gate reads a ruling only for an attempt the
    ledger accounts for — a file naming any other is not a ruling this run produced."""
    jobs = Path(layout.runs_dir) / "run-1" / "work" / "jobs.json"
    ledger = json.loads(jobs.read_text())
    job_id = skill_updates.audit_job_id(proposed_path)
    ledger["jobs"] = [row for row in ledger["jobs"] if row.get("job_id") != job_id] + [
        {"job_id": job_id, "status": "completed", "attempt": answering_attempt}]
    jobs.write_text(json.dumps(ledger), encoding="utf-8")
    path = Path(skill_updates.ruling_file(
        layout.runs_dir, "run-1", proposed_path, answering_attempt))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({
            "path": proposed_path,
            "verdict": verdict,
            "reason": reason,
            "replaces": replaces,
            "defects": [] if verdict == "accept" else [
                {"question": "Q3", "detail": "a guessed route", "quote": "/api/items",
                 "required_change": "derive the route list from endpoint-discovery"},
            ],
        }),
        encoding="utf-8",
    )


@pytest.mark.parametrize("submodule", [False, True], ids=["legacy", "enterprise-submodule"])
def test_common_phase_nine_operator_lands_and_commits_only_the_proposed_skill(tmp_path, submodule):
    project, target, layout = _project(tmp_path)
    relative = ".claude/commands/reference.md"
    owner = project
    if submodule:
        corpus = tmp_path / "enterprise"
        actor = Actor("Acceptance", "acceptance@example.test")
        with Repo.init(corpus) as repository:
            (corpus / "reference.md").write_text("old\n")
            repository.index.add(["reference.md"])
            repository.index.commit("Initial corpus", author=actor, committer=actor)
        with Repo(project) as engine:
            module = engine.create_submodule("enterprise", ".claude/commands/checks", url=str(corpus),
                                             env={"GIT_ALLOW_PROTOCOL": "file"})
            engine.index.commit("Pin corpus", author=actor, committer=actor)
            engine_head = engine.head.commit.hexsha
            with module.module() as repository, repository.config_writer() as config:
                config.set_value("user", "name", actor.name)
                config.set_value("user", "email", actor.email)
            owner = Path(module.abspath)
        relative = ".claude/commands/checks/reference.md"
        target = project / relative
    _proposal(
        layout,
        [
            {
                "path": relative,
                "check_id": "C-1",
                "content": "learned\n",
            }
        ],
    )
    (project / "unrelated.txt").write_text("workspace noise\n", encoding="utf-8")

    result = skill_landing.land(layout=layout, run_id="run-1")

    assert result.applied == (relative,)
    assert target.read_text() == "learned\n"
    committed = subprocess.run(
        ["git", "-C", str(owner), "show", "--name-only", "--format=", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    assert committed == ["reference.md" if submodule else relative]
    if submodule:
        with Repo(project) as engine:
            assert engine.head.commit.hexsha == engine_head
            with engine.submodule("enterprise").module() as corpus:
                assert engine.index.entries[(".claude/commands/checks", 0)].hexsha != corpus.head.commit.hexsha


def test_skill_growth_redacts_a_secret_before_writing_and_committing_it(tmp_path, monkeypatch):
    project, target, layout = _project(tmp_path)
    secret = "fixture-bearer-" + "a1b2c3d4e5f6a7b8c9d0e1f2a3b4"
    configuration = tmp_path / "org.yaml"
    configuration.write_text(json.dumps({"redaction": {"token_prefixes": ["fixture-bearer-"]}}))
    monkeypatch.setenv("DAST_ORG_CONFIG", str(configuration))
    _proposal(
        layout,
        [
            {
                "path": ".claude/commands/reference.md",
                "check_id": "C-1",
                "content": f"use authKey={secret}\n",
            }
        ],
    )

    skill_landing.land(layout=layout, run_id="run-1")

    committed = subprocess.run(
        ["git", "-C", str(project), "show", "HEAD:.claude/commands/reference.md"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert secret not in target.read_text(encoding="utf-8")
    assert secret not in committed
    assert "token-truncated" in committed


def test_skill_growth_refuses_a_proposal_without_a_confirmed_vulnerability(tmp_path):
    project, target, layout = _project(tmp_path)
    run_dir = Path(layout.runs_dir) / "run-1"
    (run_dir / "check_results.json").write_text(
        json.dumps(
            [
                {"check_id": "C-1", "status": "safe"},
            ]
        ),
        encoding="utf-8",
    )
    _proposal(
        layout,
        [
            {
                "path": ".claude/commands/reference.md",
                "check_id": "C-1",
                "content": "learned\n",
            }
        ],
    )
    before = subprocess.run(
        ["git", "-C", str(project), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout

    with pytest.raises(ValueError, match="not tied to a vulnerable verdict"):
        skill_landing.land(layout=layout, run_id="run-1")

    assert target.read_text(encoding="utf-8") == "old\n"
    after = subprocess.run(
        ["git", "-C", str(project), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout
    assert after == before


@pytest.mark.parametrize("edited_since", [False, True])
def test_a_body_never_lands_over_an_edit_committed_after_its_audit(tmp_path, edited_since):
    """Its author and its auditor saw the earlier version, so landing it would undo the operator's edit."""
    project, target, layout = _project(tmp_path)
    relative = ".claude/commands/reference.md"
    _proposal(layout, [{"path": relative, "check_id": "C-1", "content": "learned\n"}], audited=False)
    _ruling(layout, relative, "accept", replaces=kernel.canonical_digest(target.read_text()))
    if edited_since:
        with Repo(project) as repository:
            target.write_text("operator's own rule\n")
            actor = Actor("Acceptance", "acceptance@example.test")
            repository.index.add([relative])
            repository.index.commit("Edit the skill", author=actor, committer=actor)

    result = skill_landing.land(layout=layout, run_id="run-1")

    assert target.read_text() == ("operator's own rule\n" if edited_since else "learned\n")
    assert result.applied == (() if edited_since else (relative,))
    assert [row.reason for row in result.held] == (
        ["the file was changed after this body was audited against it"] if edited_since else [])
    assert skill_landing.land(layout=layout, run_id="run-1").applied == result.applied, "a repeat says the same"


def test_an_unaudited_proposal_is_held_back_rather_than_written_into_the_corpus(tmp_path):
    """`apply-skill-growth` writes into the skills every later run reads, so a body reaches it carrying an
    independent ruling or it does not land. No ruling is not a ruling in the proposal's favour: the run
    that proposes the body is the run that found it useful."""
    _project_root, target, layout = _project(tmp_path)
    _proposal(
        layout,
        [{"path": ".claude/commands/reference.md", "check_id": "C-1", "content": "learned\n"}],
        audited=False,
    )

    result = skill_landing.land(layout=layout, run_id="run-1")

    assert result.applied == ()
    assert [row.to_dict() for row in result.held] == [{
        "path": ".claude/commands/reference.md",
        "verdict": "unaudited",
        "reason": "no skill audit ruled on this proposal",
        "defects": [],
    }]
    assert target.read_text() == "old\n"


def test_a_rejected_proposal_is_held_back_and_says_why(tmp_path):
    """The auditor's rejection is what stops a body with a guessed route or a runtime-rewritten token from
    entering an audited check, and the reason travels with the refusal so the operator can act on it."""
    _project_root, target, layout = _project(tmp_path)
    _proposal(
        layout,
        [{"path": ".claude/commands/reference.md", "check_id": "C-1", "content": "learned\n"}],
        audited=False,
    )
    _ruling(layout, ".claude/commands/reference.md", "reject", reason="a guessed route sweeps 404s")

    result = skill_landing.land(layout=layout, run_id="run-1")

    assert result.applied == ()
    assert result.held[0].verdict == "reject"
    assert result.held[0].reason == "a guessed route sweeps 404s"
    assert target.read_text() == "old\n"


def test_a_ruling_is_found_by_the_job_that_settled_it_rather_than_by_what_its_payload_claims(tmp_path):
    """The ruling is stored through the redactor like every agent-authored file, so a credentials-store
    value that is a substring of a skill's filename rewrites the path inside it. Keyed on that claimed
    path the ruling reads as absent, the proposal reads as unaudited, and a growth the auditor accepted
    is held back with nothing saying why."""
    project_root, target, layout = _project(tmp_path)
    del project_root
    proposed = ".claude/commands/reference.md"
    _proposal(layout, [{"path": proposed, "check_id": "C-1", "content": "learned\n"}], audited=False)
    _ruling(layout, proposed, "accept")
    # What the redactor does to the payload when a store value is a substring of the skill's filename.
    ruling = Path(skill_updates.ruling_file(layout.runs_dir, "run-1", proposed, 1))
    ruling.write_text(
        json.dumps({
            "path": ".claude/commands/«redacted:operator@prod.secret».md",
            "verdict": "accept", "reason": "audited", "defects": [],
        }),
        encoding="utf-8",
    )

    result = skill_landing.land(layout=layout, run_id="run-1")

    assert result.applied == (proposed,)
    assert target.read_text() == "learned\n"


def test_a_revision_replaces_one_body_and_leaves_everything_else_where_it_was(tmp_path):
    """What the whole loop exists to do: the rejected body is replaced, so the re-review reads the answer
    and `land` would apply it. The proposal set keeps one writer per fact — the closer decides WHICH files
    this run proposes and ties each to a confirmed verdict, and a revision replaces the body of exactly the
    one its job names."""
    _project_root, _target, layout = _project(tmp_path)
    other = Path(layout.project_root) / ".claude" / "commands" / "second.md"
    other.write_text("old second\n", encoding="utf-8")
    _proposal(layout, [
        {"path": ".claude/commands/reference.md", "check_id": "C-1", "content": "first\n"},
        {"path": ".claude/commands/second.md", "check_id": "C-1", "content": "second\n"},
    ], audited=False)

    skill_updates.replace_proposal_body(
        runs_dir=layout.runs_dir, project_root=layout.project_root, run_id="run-1",
        path=".claude/commands/reference.md", content="answered\n")

    stored = json.loads(
        (Path(layout.runs_dir) / "run-1" / "artifacts" / "skill-growth.json").read_text())
    assert [(row["path"], row["content"], row["check_id"]) for row in stored["proposals"]] == [
        (".claude/commands/reference.md", "answered\n", "C-1"),
        (".claude/commands/second.md", "second\n", "C-1"),
    ]

    # A proposal the artifact does not hold, and a destination the owner would refuse, are both refused
    # here: a revision cannot introduce a proposal or move one.
    with pytest.raises(ValueError, match="does not hold one proposal"):
        skill_updates.replace_proposal_body(
            runs_dir=layout.runs_dir, project_root=layout.project_root, run_id="run-1",
            path=".claude/commands/absent.md", content="x\n")


def test_revisions_of_different_checks_that_settle_together_are_all_kept(tmp_path):
    _project_root, _target, layout = _project(tmp_path)
    commands = Path(layout.project_root) / ".claude" / "commands"
    paths = [f".claude/commands/check-{number}.md" for number in range(6)]
    for path in paths:
        (commands / Path(path).name).write_text("old\n", encoding="utf-8")
    _proposal(layout, [{"path": path, "check_id": "C-1", "content": "draft\n"} for path in paths], audited=False)
    together = threading.Barrier(len(paths))

    def revise(path):
        together.wait()
        for round_ in range(1, 6):
            skill_updates.replace_proposal_body(
                runs_dir=layout.runs_dir, project_root=layout.project_root, run_id="run-1",
                path=path, content=f"{path} {round_}\n")

    sessions = [threading.Thread(target=revise, args=(path,)) for path in paths]
    for session in sessions:
        session.start()
    for session in sessions:
        session.join()

    stored = json.loads((Path(layout.runs_dir) / "run-1" / "artifacts" / "skill-growth.json").read_text())
    assert {row["path"]: row["content"] for row in stored["proposals"]} == {path: f"{path} 5\n" for path in paths}


def test_an_unreadable_proposal_is_refused_rather_than_replaced_with_an_empty_one(tmp_path):
    """An absent artifact and a corrupt one are different facts, and only one of them is routine.

    Writing the empty default over a file that exists destroys the proposal this call was asked to
    land — and `land` would then report a clean run that learned nothing. The reader cannot tell the
    two apart on its own, so the existence of the file is what decides.
    """
    _project_root, target, layout = _project(tmp_path)
    artifact = Path(layout.runs_dir) / "run-1" / "artifacts" / "skill-growth.json"
    artifact.write_text('{"version": 1, "run_id": "run-1", "proposals": [', encoding="utf-8")

    with pytest.raises(ValueError, match="cannot read complete JSON"):
        skill_landing.land(layout=layout, run_id="run-1")

    assert artifact.read_text(encoding="utf-8").startswith('{"version": 1, "run_id": "run-1"')
    assert target.read_text(encoding="utf-8") == "old\n"


def test_a_run_that_proposed_nothing_preserves_an_explicit_empty_proposal(tmp_path):
    """Skill growth is optional, and the Phase-9 stage settles either way. The artifact is written even
    when the closer proposed nothing, so what the run decided is durable rather than inferred from an
    absent file."""
    _project_root, target, layout = _project(tmp_path)
    artifact = Path(layout.runs_dir) / "run-1" / "artifacts" / "skill-growth.json"
    assert not artifact.exists()

    result = skill_landing.land(layout=layout, run_id="run-1")

    assert result.applied == () and result.held == ()
    assert json.loads(artifact.read_text(encoding="utf-8")) == {
        "version": 1, "run_id": "run-1", "proposals": []}
    assert target.read_text(encoding="utf-8") == "old\n"


def test_no_confirmed_growth_records_a_successful_noop(tmp_path):
    _project_root, target, layout = _project(tmp_path)
    _proposal(layout, [])

    result = skill_landing.land(layout=layout, run_id="run-1")

    assert result.to_dict() == {
        "version": 1, "run_id": "run-1", "ok": True, "applied": [], "held": []}
    assert target.read_text() == "old\n"


def test_every_reason_the_corpus_may_not_be_written_is_one_recorded_answer(tmp_path):
    """A run that may not write, and a tree that may not be written to, are the same outcome.

    Both leave the proposal preserved, both name their reason in the run's own
    `skill-growth-apply.json`, and neither mutates the destination — so one caller reads one field
    rather than a result on some paths and an exception on others. The durable record is asserted
    because it is the only thing an operator or a later `apply-skill-growth` can read afterwards.
    """
    for condition in ("stop", "audit", "publish", "worktree", "index", "untracked"):
        project, target, layout = _project(tmp_path / condition)
        _proposal(
            layout,
            [
                {
                    "path": ".claude/commands/reference.md",
                    "check_id": "C-1",
                    "content": "learned\n",
                }
            ],
        )
        run_dir = Path(layout.runs_dir) / "run-1"
        if condition == "stop":
            (run_dir / ".stop-requested").write_text("stop\n", encoding="utf-8")
        elif condition == "audit":
            (run_dir / "run-state.json").write_text("{}", encoding="utf-8")
        elif condition == "publish":
            (run_dir / "work" / "jobs.json").write_text(
                json.dumps({"version": 1, "run_id": "run-1", "jobs": []}), encoding="utf-8"
            )
        elif condition in ("worktree", "index"):
            target.write_text("operator edit\n", encoding="utf-8")
            if condition == "index":
                subprocess.run(
                    ["git", "-C", str(project), "add", "--", ".claude/commands/reference.md"],
                    check=True, capture_output=True)
        elif condition == "untracked":
            subprocess.run(["git", "-C", str(project), "rm", "--cached", "-q", "--",
                            ".claude/commands/reference.md"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(project), "commit", "-qm", "untrack"],
                           check=True, capture_output=True)

        result = skill_landing.land(layout=layout, run_id="run-1")

        expected_text = "operator edit\n" if condition in ("worktree", "index") else "old\n"
        assert result.ok is True, condition
        assert result.applied == (), condition
        assert result.skipped_reason, condition
        assert target.read_text(encoding="utf-8") == expected_text, condition
        recorded = json.loads(
            (run_dir / "artifacts" / "skill-growth-apply.json").read_text(encoding="utf-8"))
        assert recorded["skipped_reason"] == result.skipped_reason, condition
        assert recorded["applied"] == [], condition
        if condition not in ("worktree", "index", "untracked"):
            assert (
                subprocess.run(
                    ["git", "-C", str(project), "status", "--porcelain", "--",
                     ".claude/commands/reference.md"],
                    capture_output=True, text=True, check=True).stdout == ""
            ), condition


def test_staging_or_commit_failure_rolls_back_worktree_and_index(tmp_path, monkeypatch):
    """A failed write, stage, or commit leaves neither a file mutation nor a staged mutation."""
    real_git = skill_landing._git
    for failure_command in ("write", "add", "commit"):
        project, target, layout = _project(tmp_path / failure_command)
        _proposal(
            layout,
            [
                {
                    "path": ".claude/commands/reference.md",
                    "check_id": "C-1",
                    "content": "learned\n",
                }
            ],
        )

        def failing_git(root, *args, _failure_command=failure_command, **kwargs):
            if args and args[0] == _failure_command:
                return subprocess.CompletedProcess(args, 1, "", f"{_failure_command} refused")
            return real_git(root, *args, **kwargs)

        with monkeypatch.context() as case_patch:
            if failure_command == "write":
                case_patch.setattr(
                    skill_landing,
                    "_write_skill",
                    lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("write refused")),
                )
            else:
                case_patch.setattr(skill_landing, "_git", failing_git)

            with pytest.raises((OSError, ValueError), match=failure_command):
                skill_landing.land(layout=layout, run_id="run-1")

        assert target.read_text(encoding="utf-8") == "old\n", failure_command
        assert (
            subprocess.run(
                ["git", "-C", str(project), "status", "--porcelain", "--", ".claude/commands/reference.md"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            == ""
        ), failure_command


def test_a_fault_is_recorded_in_the_run_before_it_is_raised(tmp_path, monkeypatch):
    """A commit the repository refuses leaves the run saying so, not saying nothing.

    What Phase 9 did with its growth is read out of the run folder — by an operator, and by the
    `dast apply-skill-growth` that re-attempts it. A fault that wrote nothing there is the one
    outcome neither of them can see, which is how a corpus that stopped growing goes unnoticed.
    """
    project, target, layout = _project(tmp_path)
    _proposal(layout, [{"path": ".claude/commands/reference.md", "check_id": "C-1",
                        "content": "learned\n"}])
    real_git = skill_landing._git
    monkeypatch.setattr(skill_landing, "_git", lambda root, *args, **kwargs: (
        subprocess.CompletedProcess(args, 1, "", "commit-msg hook refused")
        if args and args[0] == "commit" else real_git(root, *args, **kwargs)))

    with pytest.raises(ValueError, match="commit-msg hook refused"):
        skill_landing.land(layout=layout, run_id="run-1")

    recorded = json.loads(
        (Path(layout.runs_dir) / "run-1" / "artifacts" / "skill-growth-apply.json")
        .read_text(encoding="utf-8"))
    assert recorded["ok"] is False
    assert "commit-msg hook refused" in recorded["fault"]
    assert recorded["applied"] == []
    assert target.read_text(encoding="utf-8") == "old\n"


def test_a_ruling_that_does_not_read_back_stops_the_run_instead_of_the_loop_bound(tmp_path):
    """A stored ruling that no longer parses is a fault, not a round that never happened.

    The list this returns is the audit loop's only bound: it rests at `AUDIT_ROUNDS` rulings. Drop
    one silently and the round that was paid for does not count, so the loop hands out another
    session, and another, for as long as the run lives.
    """
    _, _target, layout = _project(tmp_path)
    _ruling(layout, ".claude/commands/reference.md", "reject")
    stored = Path(skill_updates.ruling_file(
        layout.runs_dir, "run-1", ".claude/commands/reference.md", 1))
    stored.write_text(json.dumps({"verdict": "reject", "reason": "audited"}), encoding="utf-8")

    with pytest.raises(ValueError, match="does not read back as a ruling"):
        skill_updates.rulings_for(
            layout.runs_dir, "run-1", ".claude/commands/reference.md", (1,))


def test_retry_finishes_a_transaction_interrupted_after_the_expected_write(tmp_path):
    project, target, layout = _project(tmp_path)
    _proposal(
        layout,
        [
            {
                "path": ".claude/commands/reference.md",
                "check_id": "C-1",
                "content": "learned\n",
            }
        ],
    )
    target.write_text("learned\n", encoding="utf-8")

    result = skill_landing.land(layout=layout, run_id="run-1")

    assert result.applied == (".claude/commands/reference.md",)
    assert target.read_text(encoding="utf-8") == "learned\n"
    assert (
        subprocess.run(
            ["git", "-C", str(project), "status", "--porcelain", "--", ".claude/commands/reference.md"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        == ""
    )


def test_producer_and_lander_reject_noncanonical_or_missing_destinations(tmp_path):
    for index, relative in enumerate((".claude/commands/missing.md", ".claude/commands/../outside.md")):
        _project_root, _target, layout = _project(tmp_path / str(index))
        _proposal(layout, [{"path": relative, "check_id": "C-1", "content": "learned\n"}])

        with pytest.raises(ValueError, match="existing command skill"):
            skill_landing.land(layout=layout, run_id="run-1")


def test_producer_and_lander_reject_duplicate_canonical_destination(tmp_path):
    _project_root, _target, layout = _project(tmp_path)
    proposal = {"path": ".claude/commands/reference.md", "check_id": "C-1", "content": "learned\n"}
    _proposal(layout, [proposal, dict(proposal)])

    with pytest.raises(ValueError, match="duplicated"):
        skill_landing.land(layout=layout, run_id="run-1")
