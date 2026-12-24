"""A preparation recipe the host cannot run is answered to the research that asked for it."""

import json

import pytest
from dastlib.domain.onboarding_models import OnboardingState
from dastlib.onboarding.worker import OnboardingWorker

from tests.unit.test_onboarding_worker import Researcher, _task


@pytest.mark.parametrize(("stored", "reason"), [
    (json.dumps({"other": {"token": "synthetic"}}), "holds no record for member"), ("{", "cannot be read"),
], ids=["absent-record", "unreadable-store"])
def test_research_goes_on_with_its_notes_when_a_recipe_names_an_unavailable_account(
    isolated_dast, tmp_path, stored, reason,
):
    session = Researcher({
        "decision": "execute", "message": "Check the login", "notes": "The login route is known",
        "operation": {
            "key": "identity", "profile": "probe", "purpose": "probe", "description": "Read the current identity",
            "argv": ["true"], "credential_refs": ["member"],
        },
    })
    worker, task, _owner = _task(isolated_dast, session)
    credentials = tmp_path / "credentials.json"
    credentials.write_text(stored)
    worker.runtime.settings.org.update(creds_path=str(credentials), preparation={"profiles": {
        "probe": {"image": "configured-probe-image", "description": "Identity probe"},
    }})

    result = OnboardingWorker(worker.runtime, session=session).run_once()

    assert result.id == task.id and result.state != OnboardingState.FAILED
    assert worker.admission.prepare_notes(task).read_text() == "The login route is known"
    assert reason in result.model_dump_json()
