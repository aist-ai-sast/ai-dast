"""A stand-in for the `aws` CLI whose SSO logins have all expired."""

import subprocess


def expired_sso_sessions(configured=None, *, calls=None):
    """An `aws` runner on which no session answers, as after every SSO login expired.

    `configured` maps a profile to the account its own configuration names — what `aws configure get
    sso_account_id` prints without a session; a profile absent from it names none. `calls` collects every
    command, so a case can show the CLI was asked at all rather than a real host's session answering.
    """
    configured = configured or {}

    def run(command, **_kwargs):
        if calls is not None:
            calls.append(command)
        profile = command[command.index("--profile") + 1]
        if command[1:3] == ["sts", "get-caller-identity"]:
            return subprocess.CompletedProcess(command, 255, stdout="", stderr="Token has expired and refresh failed")
        if command[1:4] == ["configure", "get", "sso_account_id"]:
            account = configured.get(profile, "")
            return subprocess.CompletedProcess(
                command, 0 if account else 1, stdout=f"{account}\n" if account else "", stderr="")
        raise AssertionError(f"unexpected aws call {command}")

    return run
