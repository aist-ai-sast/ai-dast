"""Behaviour of `dast/bin/dast-aws-creds`, the certificate-backed profile's credential process."""

import importlib.machinery
import importlib.util
import json
import logging
from pathlib import Path

import pytest
import yaml
from dastlib import current_run, org_config
from dastlib.observability import metrics as metrics_mod

REPO_ROOT = Path(__file__).resolve().parents[2]
CREDENTIAL_PROCESS = REPO_ROOT / "dast" / "bin" / "dast-aws-creds"

#: What the signing helper prints. Its shape is the credential-process protocol, and every value below
#: must be absent from anything this wrapper records.
HELPER_OUTPUT = json.dumps(
    {
        "Version": 1,
        "AccessKeyId": "ASIAEXAMPLEKEYID",
        "SecretAccessKey": "wJalrXUtnFEMI-K7MDENG-bPxRfiCYEXAMPLEKEY",
        "SessionToken": "IQoJb3JpZ2luX2VjEXAMPLESESSIONTOKEN",
        "Expiration": "2026-08-11T18:00:00Z",
    }
)


@pytest.fixture(autouse=True)
def _restore_logging():
    root = logging.getLogger()
    previous = list(root.handlers), root.level
    yield
    root.handlers[:] = previous[0]
    root.setLevel(previous[1])


def _load_credential_process():
    """The entry point, loaded by path: it is an executable with no suffix for an importer to key on."""
    loader = importlib.machinery.SourceFileLoader("dast_aws_creds", str(CREDENTIAL_PROCESS))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def _installation(tmp_path, monkeypatch):
    """A project root whose organisation config sends records to stderr, so a case can read them."""
    project_root = tmp_path / "project"
    (project_root / "dast" / "config").mkdir(parents=True)
    org_path = project_root / "dast" / "config" / "org.yaml"
    org_path.write_text(
        yaml.safe_dump({"logging": {"target": "stream"}}), encoding="utf-8"
    )
    monkeypatch.setenv("DAST_ORG_CONFIG", str(org_path))
    monkeypatch.setenv("DAST_PROJ", str(project_root))
    # The wrapper defaults to the journal; a case reads what it emits through stderr instead.
    monkeypatch.setenv("DAST_LOG_TARGET", "stream")
    history_dir = tmp_path / "runtime"
    history_dir.mkdir()
    return history_dir


def _argv(history_dir, state_dir, *, helper):
    return [
        "--profile", "probe-audit",
        "--certificate", "/etc/dast/roles-anywhere.crt",
        "--private-key", "/etc/dast/roles-anywhere.key",
        "--trust-anchor-arn", "arn:aws:rolesanywhere:eu-west-1:1:trust-anchor/ta",
        "--profile-arn", "arn:aws:rolesanywhere:eu-west-1:1:profile/pr",
        "--role-arn", "arn:aws:iam::1:role/SecurityAudit",
        "--region", "eu-west-1",
        "--history-dir", str(history_dir),
        "--state-dir", str(state_dir),
        "--signing-helper", str(helper),
    ]


def _fake_helper(tmp_path, *, stdout="", stderr="", exit_code=0):
    """A stand-in for the signing helper, so no private key and no AWS call are involved."""
    helper = tmp_path / "fake-signing-helper"
    helper.write_text(
        "#!/bin/sh\n"
        f"cat <<'OUT'\n{stdout}\nOUT\n"
        f"cat <<'ERR' >&2\n{stderr}\nERR\n"
        f"exit {exit_code}\n",
        encoding="utf-8",
    )
    helper.chmod(0o755)
    return helper


def _events(capsys):
    """This process's stdout, and the records it wrote — the helper's own stderr is passed through."""
    captured = capsys.readouterr()
    events = []
    for line in captured.err.splitlines():
        if line.strip().startswith("{"):
            events.append(json.loads(line))
    return captured.out, events


def test_the_credentials_reach_stdout_and_nothing_else(tmp_path, monkeypatch, capsys):
    """The helper's JSON is the protocol the AWS CLI reads, so it is passed through unchanged — and no
    element of it may appear in the journal or in the state file, which are both read by other people."""
    history_dir = _installation(tmp_path, monkeypatch)
    state_dir = tmp_path / "credential-state"
    module = _load_credential_process()
    helper = _fake_helper(tmp_path, stdout=HELPER_OUTPUT)

    assert module.main(_argv(history_dir, state_dir, helper=helper)) == 0

    stdout, events = _events(capsys)
    assert json.loads(stdout) == json.loads(HELPER_OUTPUT)
    refreshed = [event for event in events if event["event"] == "aws.credential.refreshed"]
    assert len(refreshed) == 1
    assert refreshed[0]["expires_at"] == "2026-08-11T18:00:00Z"
    assert refreshed[0]["outcome"] == "succeeded"
    state = json.loads((state_dir / "probe-audit.json").read_text(encoding="utf-8"))
    assert state["expires_at"] == "2026-08-11T18:00:00Z"
    assert state["profile"] == "probe-audit"
    written = json.dumps(events) + json.dumps(state)
    for secret in ("SecretAccessKey", "SessionToken", "wJalrXUtnFEMI", "IQoJb3JpZ2luX2Vj"):
        assert secret not in written, f"{secret} was recorded"


def test_a_run_that_does_not_resolve_leaves_the_field_empty_rather_than_naming_another(
    tmp_path, monkeypatch, capsys,
):
    """The global pointer can name a run that finished, and the journal of credential use is what an
    auditor reads — so an unresolved run is recorded as none rather than as someone else's."""
    history_dir = _installation(tmp_path, monkeypatch)
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "the-session-that-armed-it")
    current_run.write(str(history_dir), "a-run-another-session-armed")
    # This process runs inside a different session, which armed nothing.
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "a-session-that-armed-nothing")
    module = _load_credential_process()
    helper = _fake_helper(tmp_path, stdout=HELPER_OUTPUT)

    assert module.main(_argv(history_dir, tmp_path / "credential-state", helper=helper)) == 0

    _, events = _events(capsys)
    assert [event["run_id"] for event in events if event["event"] == "aws.credential.refreshed"] == [""]


def test_a_session_that_armed_a_run_has_its_credential_use_attributed_to_it(tmp_path, monkeypatch, capsys):
    """The other half: within an armed session, every refresh belongs to that run."""
    history_dir = _installation(tmp_path, monkeypatch)
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "the-scanning-session")
    current_run.write(str(history_dir), "2026-08-11_qa_deep_acme-backend", session="the-scanning-session")
    module = _load_credential_process()
    helper = _fake_helper(tmp_path, stdout=HELPER_OUTPUT)

    module.main(_argv(history_dir, tmp_path / "credential-state", helper=helper))

    _, events = _events(capsys)
    assert [event["run_id"] for event in events if event["event"] == "aws.credential.refreshed"] == [
        "2026-08-11_qa_deep_acme-backend"
    ]


def test_a_failing_helper_fails_the_step_and_says_why(tmp_path, monkeypatch, capsys):
    """A non-zero exit is what makes the AWS call fail rather than proceed without credentials, and the
    event is the only place the reason survives."""
    history_dir = _installation(tmp_path, monkeypatch)
    state_dir = tmp_path / "credential-state"
    module = _load_credential_process()
    helper = _fake_helper(tmp_path, stderr="certificate is not valid for this trust anchor", exit_code=3)

    assert module.main(_argv(history_dir, state_dir, helper=helper)) == 3

    _, events = _events(capsys)
    failures = [event for event in events if event["event"] == "aws.credential.failed"]
    assert len(failures) == 1
    assert failures[0]["outcome"] == "failed"
    assert "trust anchor" in failures[0]["reason"]
    assert not state_dir.exists(), "a failed refresh recorded a state file"


def test_the_metrics_listener_reads_the_state_file_and_skips_one_that_is_unreadable(tmp_path, monkeypatch):
    """The state file is what turns a refresh into a metric; a half-written one must contribute no
    sample rather than a zero, which would read as an expired session."""
    history_dir = _installation(tmp_path, monkeypatch)
    state_dir = tmp_path / "credential-state"
    module = _load_credential_process()
    helper = _fake_helper(tmp_path, stdout=HELPER_OUTPUT)
    module.main(_argv(history_dir, state_dir, helper=helper))
    (state_dir / "half-written.json").write_text('{"profile": "torn", "expires_at"', encoding="utf-8")

    collected = {
        metric.name: {tuple(sorted(sample.labels.items())): sample.value for sample in metric.samples}
        for metric in metrics_mod.CredentialStateCollector(str(state_dir)).collect()
    }

    # A state directory that does not exist yet is the normal state of a fresh deployment, before the
    # first refresh. It contributes no samples; raising here would 500 the whole scrape, losing every
    # other series the process publishes.
    absent = metrics_mod.CredentialStateCollector(str(tmp_path / "never-created"))
    assert all(metric.samples == [] for metric in absent.collect())

    expiry = collected["dast_aws_credential_expiry_timestamp_seconds"]
    assert [dict(labels)["profile"] for labels in expiry] == ["probe-audit"]
    assert next(iter(expiry.values())) > 0
    assert list(collected["dast_aws_credential_last_refresh_timestamp_seconds"].values())[0] > 0


def test_a_profile_source_outside_the_declared_set_is_a_configuration_error():
    """An open "anything else" branch would take a typo down the non-interactive path, and the operator's
    login gate would silently not happen."""
    with pytest.raises(org_config.AwsProfilesInvalid):
        org_config.aws_profiles({"aws": {"profiles": {"audit": {"source": "roles-anywere"}}}})
    with pytest.raises(org_config.AwsProfilesInvalid):
        org_config.aws_profiles({"aws": {"profiles": {"audit": {}}}})

    declared = org_config.aws_profiles(
        {"aws": {"profiles": {"audit": {"source": "roles-anywhere", "region": "eu-west-1"}}}}
    )
    assert declared["audit"].source == "roles-anywhere"
    assert declared["audit"].settings == {"region": "eu-west-1"}
    # The interim long-lived-key path is declarative like sso: source alone, its config lives in ~/.aws.
    keyed = org_config.aws_profiles({"aws": {"profiles": {"audit": {"source": "access-key"}}}})
    assert keyed["audit"].source == "access-key"
    # No block at all is an organisation with no AWS, not an error.
    assert org_config.aws_profiles({}) == {}


def test_a_missing_signing_helper_fails_the_call_and_names_itself(tmp_path, monkeypatch, capsys):
    """The likely real failure — a host where the helper was never installed. Exiting non-zero is what
    stops the AWS CLI proceeding without credentials, and the event is where the reason survives."""
    history_dir = _installation(tmp_path, monkeypatch)
    monkeypatch.setenv("PATH", str(tmp_path / "nothing-here"))
    module = _load_credential_process()
    argv = [item for item in _argv(history_dir, tmp_path / "state", helper="") if item != ""]
    argv.remove("--signing-helper")

    assert module.main(argv) == 1

    stdout, events = _events(capsys)
    assert stdout == "", "a failed call must put nothing on the credential protocol's stream"
    failures = [event for event in events if event["event"] == "aws.credential.failed"]
    assert len(failures) == 1
    assert module.HELPER_NAME in failures[0]["reason"]


def test_a_helper_that_prints_no_json_records_no_expiry_rather_than_a_wrong_one(tmp_path, monkeypatch, capsys):
    """An expiry the wrapper invented would be a gauge an alert trusts. Absent is the honest answer."""
    history_dir = _installation(tmp_path, monkeypatch)
    state_dir = tmp_path / "credential-state"
    module = _load_credential_process()
    helper = _fake_helper(tmp_path, stdout="not json at all")

    assert module.main(_argv(history_dir, state_dir, helper=helper)) == 0

    state = json.loads((state_dir / "probe-audit.json").read_text(encoding="utf-8"))
    assert state["expires_at"] == ""
    collected = {
        metric.name: list(metric.samples)
        for metric in metrics_mod.CredentialStateCollector(str(state_dir)).collect()
    }
    assert collected["dast_aws_credential_expiry_timestamp_seconds"] == []
    assert len(collected["dast_aws_credential_last_refresh_timestamp_seconds"]) == 1


def test_the_credential_process_reads_the_pointer_from_the_engines_own_resolution(tmp_path, monkeypatch, capsys):
    """No `--history-dir`: the tree holding the armed-run pointer is the engine's answer, so this reader
    and the session that armed the run cannot be pointed at two different trees."""
    history_dir = _installation(tmp_path, monkeypatch)
    monkeypatch.setenv("DAST_HIST", str(history_dir))
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "the-scanning-session")
    current_run.write(str(history_dir), "2026-08-11_qa_deep_acme-backend", session="the-scanning-session")
    module = _load_credential_process()
    helper = _fake_helper(tmp_path, stdout=HELPER_OUTPUT)
    argv = _argv(history_dir, tmp_path / "state", helper=helper)
    del argv[argv.index("--history-dir"):argv.index("--history-dir") + 2]

    assert module.main(argv) == 0

    _, events = _events(capsys)
    assert [event["run_id"] for event in events if event["event"] == "aws.credential.refreshed"] == [
        "2026-08-11_qa_deep_acme-backend"
    ]
