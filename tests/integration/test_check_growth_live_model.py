"""A confirmed finding taught to its check by the real model: an author, an independent auditor, a real library."""

import dataclasses
import json
import os
import subprocess
import uuid
from pathlib import Path

import pytest
from dastlib import kernel as kernel_mod, run_folder
from dastlib.cli import registry as cli_registry
from dastlib.domain.workflow_models import JobStatus, WorkflowJob
from dastlib.org_config import LibrarySettings
from dastlib.run.check_growth import GrowthStore, Outcome, Turn
from dastlib.run.check_library import CheckLibrary
from dastlib.workflow import check_namespace, engine as engine_mod, facts as facts_mod, growth_jobs

from tests.helpers.live_model import live_worker, run_live_job

pytestmark = [
    pytest.mark.integration,
    pytest.mark.live_model,
    pytest.mark.skipif(not os.environ.get("DAST_LIVE_MODEL"), reason="requires an explicitly selected model backend"),
]

HOST = "broker.invalid"
LESSON = (
    "The check stops at whether the broker accepts a CONNECT without a login. The confirmed defect was behind it: "
    "with the anonymous session open, SUBSCRIBE to another user's destination was answered with messages, and SEND to "
    "that destination was delivered. The check needs both steps, each against destinations of accounts the run owns, "
    "with a refused destination as the control."
)
CHECK = """---
description: Tests whether a STOMP message broker enforces a login.
arguments: [target_url, work_dir]
---
# STOMP broker access

Question: does the broker accept a session from a caller that presents no credential?

1. Open the broker's WebSocket endpoint and send a CONNECT frame with no `login` header. Keep the answer in
   `$work_dir/connect.txt`.
2. Send the same frame with an invented login and passcode, as the control.

A `CONNECTED` frame to step 1 is an anonymous session. An `ERROR` frame to both is a broker that enforces its login;
an `ERROR` to step 2 alone says that it checks a login only when one is presented.

Record the frames sent and received with the verdict.
"""


def _git(directory, *arguments):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.test", *arguments], cwd=directory,
                   check=True, capture_output=True)


@dataclasses.dataclass(frozen=True)
class LiveGrowth:
    """A run in its last phase with one lesson, beside a library of its own."""

    worker: object
    runtime: object
    store: object
    library: CheckLibrary
    run_id: str
    target: str

    @property
    def growths(self):
        return GrowthStore(self.runtime.layout.runs_dir, self.run_id)

    def turns(self):
        """Drive every session the lesson owes; the contract each was handed out under, in order."""
        taken = []
        while job := self._next():
            taken.append(job.agent_contract)
            run_live_job(self.runtime, self.store, self.run_id, job.job_id,
                         self.worker.runtime.load_valid_spec(self.target), self.worker.store.redactor)
        return taken

    def _next(self):
        if facts_mod.checks_await_library(self.store.runs_dir, self.run_id):
            growth_jobs.exchange(self.growths, self.library, announce=lambda *said, **_level: print(*said))
        growth_jobs.mint(self.store, self.run_id)
        sides = {growth_jobs.job_id(turn, growth.skill) for growth in self.growths.records()
                 for turn in (Turn.AUTHOR, Turn.AUDITOR)}
        return next((row for row in self.store.ledger(self.run_id).jobs
                     if row.job_id in sides and row.status == JobStatus.PENDING), None)


def live_growth(isolated_dast, monkeypatch, tmp_path, *, skill, text, lesson, verdict) -> LiveGrowth:
    worker, _owner = live_worker(isolated_dast)
    target = "broker-" + uuid.uuid4().hex[:8]
    isolated_dast.add_target(target, {
        "name": target, "scenario_type": "blackbox", "component_type": "api-backend",
        "description": "Disposable message broker", "product_family": "acceptance",
        "environments": {"default_tier": "test", "test": {
            "addresses": {"application": f"http://{HOST}"}, "rules": "full"}},
        "assets": [{"id": "application", "required_checks": [
            {"id": verdict["check_id"], "skill": "auth", "scope": "anonymous access"}]}],
    })
    run_id = "growth-" + uuid.uuid4().hex[:8]
    isolated_dast.export_env(monkeypatch)
    isolated_dast.bootstrap(run_id, target)
    run_dir = isolated_dast.arm(run_id, target, tier="test", env_rules="full")
    (run_dir / "work").mkdir(exist_ok=True)
    (run_dir / "work").chmod(0o2770)
    runtime = worker.runtime.for_run(run_id)
    layout = runtime.layout
    (run_dir / "check_results.json").write_text(json.dumps([verdict]), encoding="utf-8")
    kernel_mod.jdump(run_folder.skill_growth_file(layout.runs_dir, run_id), {
        "version": 2, "run_id": run_id,
        "lessons": [{"skill": skill, "check_ids": [verdict["check_id"]], "lesson": lesson}]})

    remote, checks = tmp_path / "library.git", Path(check_namespace.checks_dir(layout.project_root))
    _git(tmp_path, "init", "--quiet", "--bare", "--initial-branch=main", str(remote))
    (checks / f"{skill}.md").write_text(text, encoding="utf-8")
    _git(checks, "init", "--quiet", "--initial-branch=main")
    _git(checks, "add", ".")
    _git(checks, "commit", "--quiet", "-m", "checks")
    _git(checks, "remote", "add", "origin", str(remote))
    _git(checks, "push", "--quiet", "origin", "main")
    credentials = tmp_path / "library-credentials.json"
    credentials.write_text('{"checks-publisher": {"secret": "unused by a local remote"}}', encoding="utf-8")
    library = CheckLibrary(str(checks), LibrarySettings(
        accepted_branch="main", growth_branch="growth", author_name="Growth", author_email="g@example.test",
        credential_ref="checks-publisher"), str(credentials))
    # GitHub is outside this check: what is judged is what the two sessions write and rule.
    monkeypatch.setattr(library, "request_review", lambda: None)
    store = cli_registry._workflow_store(runtime, writes=True)
    state_file = run_folder.run_state_file(layout.runs_dir, run_id)
    kernel_mod.jdump(state_file, {**kernel_mod.jload(state_file), "phase": "9", "audit_done": True})
    closer = engine_mod.SKILL_GROWTH_JOB
    store.add_job(run_id, WorkflowJob(job_id=closer, executor=engine_mod.ENGINE_CLAIMANT, purpose="mechanical",
                                      objective="already closed", phase="9"))
    claim = store.claim(run_id, engine_mod.ENGINE_CLAIMANT, job_id=closer)
    store.complete(run_id, closer, claim.claim_token, {"outcome": "settled"})
    return LiveGrowth(worker, runtime, store, library, run_id, target)


def test_live_a_lesson_becomes_an_audited_text_of_its_check(isolated_dast, monkeypatch, tmp_path):
    grown = live_growth(isolated_dast, monkeypatch, tmp_path, skill="stomp-broker", text=CHECK, lesson=LESSON, verdict={
        "target": HOST, "item": "anonymous broker session", "status": "vuln", "check_id": "BROKER",
        "hypothesis": "The broker authorises neither SUBSCRIBE nor SEND.",
        "reasoning": "An anonymous session was CONNECTED. SUBSCRIBE to the second own account's destination returned "
                     "the message SEND put there from the anonymous session. An invented destination returned ERROR."})

    turns = grown.turns()

    growth = grown.growths.begun("stomp-broker")
    print(json.dumps({"turns": turns, "rulings": [
        version.ruling.model_dump(mode="json") for version in growth.versions if version.ruling]}, indent=1))
    assert growth.outcome == Outcome.PUBLISHED
    published = grown.library.revision(grown.library.head(), "stomp-broker.md").text
    assert published == growth.text != CHECK
