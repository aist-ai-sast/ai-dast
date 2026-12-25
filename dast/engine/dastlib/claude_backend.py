"""Resolve one Claude connection for scan jobs and onboarding research."""

import hashlib
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from dastlib import kernel, model_acceptance
from dastlib.credentials_store import load_credentials_store
from dastlib.domain.claude_models import (
    AUTH_ENVIRONMENT,
    MODEL_ENVIRONMENT,
    PROVIDER_ENVIRONMENT,
    ClaudeBackend,
    ClaudeSettings,
    ModelAlias,
)
from dastlib.model_capabilities import context_environment
from dastlib.secret_scrub import ProjectRedactor

#: The client's own switch for unattended sessions: a call refused for capacity (HTTP 429 or 529) is repeated
#: inside the session until the backend serves it, instead of ending the session. The client decides by the
#: status the backend answered with, so it holds for every compatible backend; a refusal the backend marks as
#: not to be repeated, such as an exhausted balance, still ends the session.
WAIT_OUT_CAPACITY = "CLAUDE_CODE_RETRY_WATCHDOG"


@dataclass(frozen=True)
class ClaudeConnection:
    environment: dict[str, str]
    config_directory: Path | None
    redact: ProjectRedactor
    arguments: tuple[str, ...] = ()

    @property
    def waits_out_capacity(self) -> bool:
        """Whether this session's client repeats a call the backend refuses for capacity without a bound."""
        return self.environment.get(WAIT_OUT_CAPACITY, "") not in ("", "0", "false")


def selected_backend(org: Mapping, inherited: Mapping[str, str]) -> tuple[str, ClaudeBackend]:
    """The backend this process selects — `DAST_CLAUDE_BACKEND`, else the configured one — and its name."""
    settings = ClaudeSettings.model_validate(org.get("claude") or {})
    selected = inherited.get("DAST_CLAUDE_BACKEND") or settings.backend
    if selected not in settings.backends:
        raise ValueError(f"Claude backend {selected!r} is not configured")
    return selected, settings.backends[selected]


@contextmanager
def prepare_connection(
    org: Mapping, *, state_directory: Path, inherited: Mapping[str, str],
    redactor: ProjectRedactor, acceptance_directory: Path | None, waits_out_capacity: bool = True,
    live_input: bool = False,
) -> Iterator[ClaudeConnection]:
    """Resolve the selected backend's connection for one session.

    `acceptance_directory` holds the acceptance records; a compatible backend without a passing one is
    refused. None skips the check, and only a measurement of the backend itself may pass it.

    `live_input` is whether the session takes messages while it works, which acceptance proves separately.

    `waits_out_capacity` is whether the session outlasts a backend at its limit. A measurement never does: it
    reports the limit.
    """
    if acceptance_directory is not None:
        model_acceptance.require_accepted(
            acceptance_directory, *selected_backend(org, inherited), inherited, live_input=live_input)
    connection = _resolve_connection(
        org, state_directory=state_directory, inherited=inherited, redactor=redactor,
    )
    if waits_out_capacity and acceptance_directory is not None:
        connection.environment.setdefault(WAIT_OUT_CAPACITY, "1")
    settings_file = None
    if connection.config_directory and "ANTHROPIC_BASE_URL" in connection.environment:
        settings_file = connection.config_directory / f"connection-{uuid.uuid4().hex}.json"
        values = {
            name: connection.environment.get(name, "")
            for name in (*MODEL_ENVIRONMENT, *PROVIDER_ENVIRONMENT)
        }
        kernel.atomic_jdump(settings_file, {"env": values, "apiKeyHelper": ""}, mode=0o600)
        connection = ClaudeConnection(
            connection.environment, connection.config_directory, connection.redact,
            ("--settings", str(settings_file)),
        )
    try:
        yield connection
    finally:
        if settings_file:
            settings_file.unlink(missing_ok=True)


def _resolve_connection(org, *, state_directory, inherited, redactor):
    selected, backend = selected_backend(org, inherited)
    environment = dict(inherited)
    directory = _config_directory(selected, backend, state_directory)
    if backend.base_url:
        # A different service must never receive ambient subscription or API credentials.
        for name in (*MODEL_ENVIRONMENT, "CLAUDE_CONFIG_DIR", *PROVIDER_ENVIRONMENT):
            environment.pop(name, None)
        environment["ANTHROPIC_BASE_URL"] = str(backend.base_url).rstrip("/")
        environment["ANTHROPIC_API_KEY"] = ""
        environment["ANTHROPIC_AUTH_TOKEN"] = "local"
        environment["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
    if backend.model:
        environment["ANTHROPIC_MODEL"] = backend.model
    for alias in ModelAlias:
        model = backend.model if backend.base_url else ""
        if model:
            environment[f"ANTHROPIC_DEFAULT_{alias.upper()}_MODEL"] = model
    token = _token(backend, org, inherited)
    environment.update(context_environment(backend, token=token))
    if token:
        for name in AUTH_ENVIRONMENT:
            environment.pop(name, None)
        environment["ANTHROPIC_API_KEY"] = ""
        environment["ANTHROPIC_AUTH_TOKEN"] = token
    if directory:
        environment["CLAUDE_CONFIG_DIR"] = str(directory)
    secrets = [
        (environment[name], f"model.{name}") for name in AUTH_ENVIRONMENT
        if environment.get(name) and not (backend.base_url and not token and name == "ANTHROPIC_AUTH_TOKEN")
    ]
    credential_file = directory / ".credentials.json" if directory else None
    return ClaudeConnection(environment, directory, redactor.including(
        secrets, credential_path=str(credential_file) if credential_file else ""))


def _token(backend, org, inherited):
    if backend.auth_token_env:
        token = inherited.get(backend.auth_token_env)
        if not token:
            raise ValueError("the configured Claude backend token environment variable is unavailable")
        return token
    if backend.auth_token_ref:
        credentials = load_credentials_store(org.get("creds_path")) or {}
        record = credentials.get(backend.auth_token_ref)
        token = record.get("token") if isinstance(record, dict) else None
        if not isinstance(token, str) or not token:
            raise ValueError("the configured Claude backend credential has no token")
        return token
    return ""


def _config_directory(selected, backend, state_directory):
    if backend.auth_directory:
        directory = Path(backend.auth_directory).expanduser().resolve(strict=True)
        if not directory.is_dir() or directory in (Path("/"), Path.home()):
            raise ValueError("Claude auth_directory must be a dedicated directory")
        return directory
    if backend.base_url:
        identity = hashlib.sha256(f"{selected}\n{backend.base_url}".encode()).hexdigest()
        directory = state_directory / "claude-clients" / identity
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory.chmod(0o700)
        return directory
    return None
