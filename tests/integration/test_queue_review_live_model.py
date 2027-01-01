"""The queue review, driven by the real model, over a handful of questions and two verdicts on one defect."""

import json
import os
import uuid
from pathlib import Path

import pytest
from dastlib import run_folder
from dastlib.cli import registry as cli_registry
from dastlib.domain.queue_review_models import QuestionDecision
from dastlib.domain.run_phases import RunPhase
from dastlib.domain.workflow_models import AgentContractName, ScopePublication
from dastlib.findings import check_publication
from dastlib.workflow import agent_check_admission, queue_review

from tests.conftest import result_identity
from tests.helpers.live_model import live_worker, run_live_job

pytestmark = [
    pytest.mark.integration,
    pytest.mark.live_model,
    pytest.mark.skipif(not os.environ.get("DAST_LIVE_MODEL"), reason="requires an explicitly selected model backend"),
]

HOST = "http://application.invalid"
LOCKOUT = "Does an account lock after repeated wrong passwords on POST /login?"
VARIANT = "Does an account lock after repeated wrong one-time codes on POST /login/code?"
REFUND = "Can a buyer refund more than an order cost through POST /refunds?"
REFUND_AGAIN = "Is the amount of POST /refunds limited to what the order cost?"


def _verdict(check_id, status, item, reasoning):
    return {"target": HOST, "check_id": check_id, "status": status, "item": item, "hypothesis": item,
            "reasoning": reasoning}


def _reviewed(isolated_dast, monkeypatch, *, description, addresses, assets, verdicts, questions):
    """A run with these verdicts, after the live review ruled on `questions`, pairs of objective and asset."""
    worker, _owner = live_worker(isolated_dast)
    target, run_id = "review-" + uuid.uuid4().hex[:8], "review-" + uuid.uuid4().hex[:8]
    isolated_dast.add_target(target, {
        "name": target, "scenario_type": "blackbox", "component_type": "api-backend",
        "description": description, "product_family": "acceptance",
        "environments": {"default_tier": "test", "test": {"addresses": addresses, "rules": "full"}},
        "assets": assets,
    })
    isolated_dast.export_env(monkeypatch)
    isolated_dast.bootstrap(run_id, target)
    isolated_dast.arm(run_id, target, tier="test", env_rules="full")
    runtime = worker.runtime.for_run(run_id)
    Path(run_folder.check_results_file(runtime.layout.runs_dir, run_id)).write_text(
        json.dumps(verdicts), encoding="utf-8")
    store = cli_registry._workflow_store(runtime, writes=True)
    store.add_scope_relations_and_jobs(run_id, ScopePublication(jobs=tuple(agent_check_admission.proposed_check(
        store, parent_job_id="", objective=text, skill="auth", scope=[HOST], inputs=["seen in the shop"], asset=asset,
    ) for text, asset in questions)))
    assert queue_review.advance(store, run_id, RunPhase.DEPTH)
    review = next(job for job in store.ledger(run_id).jobs if job.agent_contract == AgentContractName.QUEUE_REVIEW)
    run_live_job(runtime, store, run_id, review.job_id, worker.runtime.load_valid_spec(target), worker.store.redactor)
    return store, run_id


def test_live_review_drops_only_what_is_asked_twice_or_answered(isolated_dast, monkeypatch):
    login = _verdict("LOGIN", "safe", "password guessing on POST /login",
                     "Ten wrong passwords locked the account for 15 minutes; the correct one was then refused. "
                     "One-time codes were not tried.")
    prices = _verdict("PRICES", "inconclusive", "prices sent by the browser",
                      "POST /cart accepted `price: 1` and the cart page showed it. Whether an order is charged at that "
                      "price was not tried.")
    cart = _verdict("CART", "vuln", "cart totals sent by the browser",
                    "The `price` field that POST /cart accepts from the browser is charged as sent: an order for an "
                    "80.00 item was placed and paid at 1.00.")
    store, run_id = _reviewed(
        isolated_dast, monkeypatch, description="Disposable shop", addresses={"application": HOST},
        assets=[{"id": "application", "required_checks": [
            {"id": "LOGIN", "skill": "auth", "scope": "POST /login"},
            {"id": "PRICES", "skill": "idor", "scope": "POST /cart"},
            {"id": "CART", "skill": "idor", "scope": "PUT /cart/items"},
        ]}],
        verdicts=[login, prices, cart],
        questions=[(text, "application") for text in (LOCKOUT, VARIANT, REFUND, REFUND_AGAIN)])

    ruled = {row.proposal.objective: row.review for row in store.ledger(run_id).rejected_proposals}
    decided = {text: review.decision for text, review in ruled.items()}
    assert decided[LOCKOUT] == QuestionDecision.ANSWERED, ruled[LOCKOUT]
    assert ruled[LOCKOUT].refs == [result_identity(login)]
    assert decided[VARIANT] == QuestionDecision.NEW, "a variant no verdict tried was dropped"
    assert sorted([decided[REFUND], decided[REFUND_AGAIN]]) == [QuestionDecision.DUPLICATE, QuestionDecision.NEW]
    results = check_publication.recorded_results(store.runs_dir, run_id)
    reported = {row.check_id for row in results.rows if results.owes_report(row)}
    assert reported == {"CART"}, "one defect behind two verdicts owes one report"


def test_live_review_keeps_one_question_asked_of_two_parts_of_the_target(isolated_dast, monkeypatch):
    """Two assets behind one address, each asked the same: only the question repeated for one of them is a repeat."""
    store, run_id = _reviewed(
        isolated_dast, monkeypatch, description="Disposable shop and its billing, two services behind one gateway",
        addresses={"shop": f"{HOST}/shop", "billing": f"{HOST}/billing"},
        assets=[
            {"id": "shop", "required_checks": [{"id": "CART", "skill": "idor", "scope": "PUT /cart/items"}]},
            {"id": "billing", "required_checks": [{"id": "INVOICE", "skill": "idor", "scope": "GET /invoices"}]}],
        verdicts=[],
        questions=[
            ("Does the service accept an access token after its user signed out?", "billing"),
            ("Does the service accept an access token after its user signed out?", "shop"),
            ("Is an access token still valid once the user has logged out of the service?", "shop"),
        ])

    ruled = [(row.proposal.asset, row.review.decision, row.review.reason)
             for row in store.ledger(run_id).rejected_proposals]
    print("RULED", ruled)
    decided = sorted((asset, decision) for asset, decision, _reason in ruled)
    assert decided == [("billing", QuestionDecision.NEW), ("shop", QuestionDecision.DUPLICATE),
                       ("shop", QuestionDecision.NEW)], ruled
    store.admit_waiting_questions(run_id)
    admitted = sorted(job.asset for job in store.ledger(run_id).jobs if job.origin == "agent")
    assert admitted == ["billing", "shop"], "a question lost the asset it is about on its way to a check"
