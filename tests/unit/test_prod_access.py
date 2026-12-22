"""What the Phase-7b production-access measurement answers, and what the gate then does about it.

`unavailable` is the only measurement that raises a hard gate, and under a registered
`prod_validation.on_unavailable=abort` that gate ends a run holding confirmed findings — so each
branch is asserted against the consequence it carries, and the producer is driven into the consumer
rather than both being pinned to the same literal.
"""

from __future__ import annotations

import json
import pathlib
import urllib.error

import pytest
from dastlib import run_folder
from dastlib.registry.targets import TargetSpec
from dastlib.run import prod_access as prod_access_mod
from dastlib.workflow import facts as facts_mod

RUN_ID = "2026-09-03_sandbox_light_probe"


def _spec(*, prod=True, client_id="toy-reader", token_url="https://{host}/toy/identity/token"):
    method = {"id": "password-grant", "type": "oauth2-password", "token_url": token_url, "asset": "app"}
    if client_id:
        method["client_id"] = client_id
    environments = {
        "default_tier": "test",
        "test": {"stands": ["sandbox"], "addresses": {"app": "https://{stand}.example.test"}, "rules": "full"},
    }
    if prod:
        environments["prod"] = {"addresses": {"app": "https://prod.example.test"}, "rules": "controlled-write"}
    return TargetSpec.from_mapping({
        "name": "probe-target",
        "environments": environments,
        "assets": [{"id": "app", "required_checks": [{"id": "AUTHZ", "skill": "idor"}]}],
        "auth": {
            "methods": [method],
            "accounts": [
                {"ref": "primary"},
                {"ref": "prod-primary", "tier": "prod"},
            ],
        },
    })


def _run(tmp_path, *, findings=True):
    """A run folder holding one confirmed non-production finding, or none."""
    runs_dir = tmp_path / "runs"
    (runs_dir / RUN_ID).mkdir(parents=True)
    rows = [{
        "target": "https://sandbox.example.test",
        "item": "AUTHZ",
        "check_id": "AUTHZ",
        "status": "vuln",
    }] if findings else []
    (runs_dir / RUN_ID / "check_results.json").write_text(json.dumps(rows), encoding="utf-8")
    return str(runs_dir)


def _store(tmp_path, payload):
    path = tmp_path / "creds.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


def _probe(tmp_path, *, spec=None, findings=True, creds=None, creds_path=None, armed_spec=None):
    runs_dir = _run(tmp_path, findings=findings)
    if armed_spec is not None:
        snapshot = pathlib.Path(runs_dir) / RUN_ID / "snapshot"
        snapshot.mkdir(parents=True, exist_ok=True)
        (snapshot / "target-spec.armed.json").write_text(armed_spec, encoding="utf-8")
    path = creds_path if creds_path is not None else _store(tmp_path, creds or {})
    payload = prod_access_mod.probe(
        spec or _spec(), runs_dir=runs_dir, run_id=RUN_ID, creds_path=path)
    return runs_dir, payload


class _Answer:
    """What a token endpoint hands back on success, as a context manager like `urlopen`'s."""

    def __init__(self, status):
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


def _answers(status):
    """A fake token endpoint answering one HTTP status."""
    def urlopen(request, timeout=None):
        if status >= 400:
            raise urllib.error.HTTPError(request.full_url, status, "refused", {}, None)
        return _Answer(status)
    return urlopen


def test_no_finding_owes_a_production_verdict_so_nothing_is_measured(tmp_path):
    """A run with nothing to validate must not authenticate to production at all."""
    _runs_dir, payload = _probe(tmp_path, findings=False, creds={"prod-primary@prod": {"secret": "x"}})

    assert payload["status"] == prod_access_mod.NOT_REQUIRED


def test_a_run_holding_no_production_key_is_definitively_unable_to_validate(tmp_path):
    """The store answers for the environment, so a test-only credential is not production access."""
    runs_dir, payload = _probe(tmp_path, creds={"primary@sandbox": {"email": "a@b.test", "secret": "x"}})

    assert payload["status"] == prod_access_mod.UNAVAILABLE
    assert "prod-primary@prod" in payload["detail"]
    assert facts_mod.prod_access_unproven(runs_dir, RUN_ID) is True


def test_a_torn_armed_spec_still_leaves_phase_seven_b_a_measurement(tmp_path):
    """Phase 7b owes an artifact whatever it finds, including that it could not find out.

    The production asset is read from the armed spec, so a spec this engine cannot read makes the
    question unanswerable. Refusing before the write would leave no `prod-access.json` at all, and the
    completion gate reads an absent one as a run that never measured — which no later phase revisits,
    so the run would carry that silence to the end.
    """
    runs_dir, payload = _probe(tmp_path, armed_spec='{"name": "twostand')

    assert payload["status"] == prod_access_mod.UNKNOWN
    assert "target-spec.armed.json" in payload["detail"], \
        f"the measurement does not name the artifact nobody could read: {payload['detail']!r}"
    assert pathlib.Path(run_folder.prod_access_file(runs_dir, RUN_ID)).is_file(), \
        "phase 7b recorded no measurement, so its gate can never be settled"
    assert facts_mod.prod_access_unproven(runs_dir, RUN_ID) is False, \
        "an unreadable spec was read as proof that production needs no validation"


def test_an_unreadable_store_is_our_own_fault_and_never_ends_the_run(tmp_path):
    """A store the run cannot read proves nothing about production; `unavailable` would halt the run."""
    runs_dir, payload = _probe(tmp_path, creds_path=str(tmp_path / "absent.json"))

    assert payload["status"] == prod_access_mod.UNKNOWN
    assert facts_mod.prod_access_unproven(runs_dir, RUN_ID) is False


def test_a_spec_with_no_production_tier_identifies_nothing_to_validate_against(tmp_path):
    runs_dir, payload = _probe(
        tmp_path, spec=_spec(prod=False), creds={"prod-primary@prod": {"secret": "x"}})

    assert payload["status"] == prod_access_mod.UNAVAILABLE
    assert facts_mod.prod_access_unproven(runs_dir, RUN_ID) is True


@pytest.mark.parametrize(
    ("spec_kwargs", "reason"),
    [
        ({"client_id": ""}, "client_id"),
        ({"token_url": "http://prod.example.test/toy/identity/token"}, "https"),
        ({"token_url": "https://attacker.example.test/token"}, "production host"),
    ],
)
def test_a_request_the_probe_cannot_form_is_unknown_and_never_leaves_with_a_credential(
        tmp_path, monkeypatch, spec_kwargs, reason):
    """A grant this probe cannot drive — and one whose endpoint is not the production host over https —
    answers `unknown` without attaching the stored production credential to anything."""
    attempted = []
    monkeypatch.setattr(
        prod_access_mod.credentialed_http_mod, "no_redirect_open",
        lambda *args, **kwargs: attempted.append(args) or _answers(200)(*args, **kwargs))

    runs_dir, payload = _probe(
        tmp_path, spec=_spec(**spec_kwargs),
        creds={"prod-primary@prod": {"email": "a@b.test", "secret": "x"}})

    assert payload["status"] == prod_access_mod.UNKNOWN
    assert reason in payload["detail"]
    assert attempted == []
    assert facts_mod.prod_access_unproven(runs_dir, RUN_ID) is False


def test_production_accepting_the_credential_leaves_no_gate_to_raise(tmp_path, monkeypatch):
    monkeypatch.setattr(prod_access_mod.credentialed_http_mod, "no_redirect_open", _answers(200))

    runs_dir, payload = _probe(
        tmp_path, creds={"prod-primary@prod": {"email": "a@b.test", "secret": "x"}})

    assert payload["status"] == prod_access_mod.AVAILABLE
    assert payload["host"] == "https://prod.example.test"
    assert payload["addresses"] == {"app": "https://prod.example.test"}
    assert facts_mod.prod_access_unproven(runs_dir, RUN_ID) is False


def test_production_rejecting_the_credential_is_the_answer_the_gate_exists_for(tmp_path, monkeypatch):
    monkeypatch.setattr(prod_access_mod.credentialed_http_mod, "no_redirect_open", _answers(401))

    runs_dir, payload = _probe(
        tmp_path, creds={"prod-primary@prod": {"email": "a@b.test", "secret": "x"}})

    assert payload["status"] == prod_access_mod.UNAVAILABLE
    assert facts_mod.prod_access_unproven(runs_dir, RUN_ID) is True


def test_a_malformed_request_is_not_read_as_a_rejected_credential(tmp_path, monkeypatch):
    """HTTP 400 says the endpoint refused the REQUEST, which is ours to form: halting a run holding
    findings on that is the failure the conditional gate exists to remove."""
    monkeypatch.setattr(prod_access_mod.credentialed_http_mod, "no_redirect_open", _answers(400))

    runs_dir, payload = _probe(
        tmp_path, creds={"prod-primary@prod": {"email": "a@b.test", "secret": "x"}})

    assert payload["status"] == prod_access_mod.UNKNOWN
    assert facts_mod.prod_access_unproven(runs_dir, RUN_ID) is False


def test_a_measurement_taken_before_any_finding_existed_leaves_production_unproven(tmp_path):
    """The late-queue path: a finding first confirmed after Phase 7b closed reads this artifact, and a
    `not-required` answer must not read as reachability — that skips the gate for the one case
    `_mint_derived_queue_jobs` exists to serve."""
    runs_dir, payload = _probe(tmp_path, findings=False, creds={"prod-primary@prod": {"secret": "x"}})

    assert payload["status"] == prod_access_mod.NOT_REQUIRED
    assert facts_mod.prod_access_unproven(runs_dir, RUN_ID) is True


def test_a_run_with_no_measurement_at_all_leaves_production_unproven(tmp_path):
    runs_dir = _run(tmp_path)

    assert facts_mod.prod_access_unproven(runs_dir, RUN_ID) is True
