"""The report writer, driven by the real model, on a verdict that cedes one subject to another verdict.

The writer states the finding for a developer, without the scan's own bookkeeping, and leaves the subject
another of the run's reports owns to that report. The assertions read the finding the engine stored.
"""

import json
import os
import re
import uuid
from pathlib import Path

import pytest
from dastlib import finding_sidecar, report_tree, run_folder
from dastlib.cli import registry as cli_registry
from dastlib.domain.finding_models import InconclusiveFinding

from tests.conftest import result_identity
from tests.helpers.live_model import live_worker, run_live_job

pytestmark = [
    pytest.mark.integration,
    pytest.mark.live_model,
    pytest.mark.skipif(not os.environ.get("DAST_LIVE_MODEL"), reason="requires an explicitly selected model backend"),
]

#: How the ceded subject is named; the ceding report may point at it, but not lead with it.
CEDED_SUBJECT = "credential generator"


def test_live_report_writes_for_a_developer_and_leaves_a_ceded_subject_to_its_owner(isolated_dast, monkeypatch):
    worker, _owner = live_worker(isolated_dast)
    target = "ceding-" + uuid.uuid4().hex[:8]
    isolated_dast.add_target(target, {
        "name": target, "scenario_type": "blackbox", "component_type": "api-backend",
        "description": "Disposable acceptance target with two overlapping crypto checks",
        "product_family": "acceptance",
        "environments": {"default_tier": "test", "test": {
            "addresses": {"application": "http://application.invalid"}, "rules": "full"}},
        "assets": [{"id": "application", "required_checks": [
            {"id": "CRYPTO", "skill": "auth", "scope": "download credentials"},
            {"id": "RANDOM", "skill": "auth", "scope": "identifier randomness"},
        ]}],
    })
    run_id = "ceding-report-" + uuid.uuid4().hex[:8]
    isolated_dast.export_env(monkeypatch)
    isolated_dast.bootstrap(run_id, target)
    isolated_dast.arm(run_id, target, tier="test", env_rules="full")
    runtime = worker.runtime.for_run(run_id)
    host = "http://application.invalid"
    owner = {
        "target": host, "item": "download credential generator", "status": "inconclusive", "check_id": "CRYPTO",
        "severity": {"label": "High"},
        "hypothesis": "The ?credentials= value gating downloads is predictable.",
        "reasoning": "The generator is a package-level math/rand source seeded from the clock at start-up and "
        "shared by every tenant; live prediction was not attempted.",
    }
    ceding = {
        "target": host, "item": "object identifier randomness", "status": "inconclusive", "check_id": "RANDOM",
        "severity": {"label": "Medium"},
        "hypothesis": "Object identifiers are time-ordered and enumerable across tenants.",
        # The credential generator is examined here as well — it shares the process-global source — and the
        # reasoning says so in substance; only the `ceded` field says another verdict owns it.
        "reasoning": "Every identifier is minted by uuid.NewRandom (v4), so identifiers are not enumerable. The "
        "download credential generator draws from the same clock-seeded math/rand stream. The OAuth state is "
        "drawn in the browser and its source could not be read from the served bundle, so whether it is "
        "predictable stays open.",
        "blocking_precondition": ["The source of the browser code that draws the OAuth state: the bundle is minified."],
        "ceded": [{"subject": "the download credential generator", "owner_verdict_id": result_identity(owner)}],
    }
    results = Path(run_folder.check_results_file(runtime.layout.runs_dir, run_id))
    results.write_text(json.dumps([owner, ceding]), encoding="utf-8")

    store = cli_registry._workflow_store(runtime, writes=True)
    report = next(job for job in store.planned_queue_jobs(run_id, "report") if job.queue_item == ceding["item"])
    store.add_job(run_id, report)
    spec = worker.runtime.load_valid_spec(target)

    run_live_job(runtime, store, run_id, report.job_id, spec, worker.store.redactor)

    sidecars = list(report_tree.run_finding_sidecars(runtime.layout.reports_dir, run_id))
    assert len(sidecars) == 1, sidecars
    finding, _unreadable = finding_sidecar.decoded(
        InconclusiveFinding, json.loads(Path(sidecars[0]).read_text(encoding="utf-8")),
    )
    assert finding.blocking_precondition == ceding["blocking_precondition"]
    assert not re.search(r"\bseqs?\b", finding.summary, re.IGNORECASE), finding.summary
    assert result_identity(ceding) not in finding.summary and ceding["check_id"] not in finding.summary
    assert "**Not checked.**" in finding.summary, "the client is not told what is missing"
    headline = f"{finding.title} {finding.summary.split(chr(10))[0]}".lower()
    assert CEDED_SUBJECT not in headline, "the ceding report leads with the subject another report owns"
