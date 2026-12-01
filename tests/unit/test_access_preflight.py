"""Which declared AWS access reaches an account, read from the profiles the organisation declares."""

import json
from types import SimpleNamespace

from dastlib.run import access_preflight as access_preflight_mod

from tests.helpers.aws_cli import expired_sso_sessions

ORG = {"aws": {"profiles": {"cloud-a": {"source": "sso"}, "cloud-b": {"source": "sso"}}}}
CONFIGURED = {"cloud-a": "111111111111", "cloud-b": "222222222222"}


def test_a_person_is_sent_only_to_a_profile_that_reaches_the_account():
    """An operator action naming a profile in another account is a dead end found only after logging in.
    Expired logins still say which account they would reach, so the answer holds without a session."""
    expired = expired_sso_sessions(CONFIGURED)
    reaching = access_preflight_mod.aws_access_for(ORG, "222222222222", run=expired)
    unreachable = access_preflight_mod.aws_access_for(ORG, "333333333333", run=expired)

    assert "cloud-b" in reaching and "cloud-a" not in reaching
    assert "333333333333" in unreachable
    assert "cloud-a" not in unreachable and "cloud-b" not in unreachable


def test_a_live_session_answers_with_the_account_it_is():
    def live(command, **_kwargs):
        assert command[1:3] == ["sts", "get-caller-identity"], "a live session needs no configuration read"
        assert "--no-cli-auto-prompt" in command, "a prompting CLI would hold the preflight to its timeout"
        return SimpleNamespace(returncode=0, stdout=json.dumps("111111111111"), stderr="")

    reach = access_preflight_mod.aws_reach("cloud-a", run=live)

    assert (reach.account, reach.live) == ("111111111111", True)


def test_unreadable_declared_profiles_still_name_the_account_a_person_needs():
    """Teardown hands the resource to a person through this sentence; a malformed profiles block must
    not take the hand-off down with it."""
    access = access_preflight_mod.aws_access_for({"aws": {"profiles": ["not", "a", "mapping"]}}, "444444444444")

    assert "444444444444" in access and "cannot be read" in access
