"""Installation-owned Claude connection profiles shared by execution and credential redaction."""

from enum import StrEnum
from typing import Literal

from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field, model_validator


class ModelAlias(StrEnum):
    HAIKU = "haiku"
    SONNET = "sonnet"
    OPUS = "opus"
    FABLE = "fable"


AUTH_ENVIRONMENT = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN")
PROVIDER_ENVIRONMENT = ("CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY")
MODEL_ENVIRONMENT = (
    *AUTH_ENVIRONMENT, "ANTHROPIC_BASE_URL", "ANTHROPIC_MODEL",
    *(f"ANTHROPIC_DEFAULT_{alias.upper()}_MODEL" for alias in ModelAlias),
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
    "CLAUDE_CODE_MAX_CONTEXT_TOKENS",
)


class ModelProvider(StrEnum):
    """Which kind of server one Claude backend reaches. The local ones report their own capacity."""

    ANTHROPIC_COMPATIBLE = "anthropic-compatible"
    OLLAMA = "ollama"
    LLAMACPP = "llamacpp"


#: Providers whose inference server runs locally, so a backend naming one names its server URL.
LOCAL_PROVIDERS = frozenset((ModelProvider.OLLAMA, ModelProvider.LLAMACPP))


class ClaudeBackend(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    base_url: AnyHttpUrl | None = None
    model: str = ""
    #: Members as a `Literal`, so the published config schema states the values inline.
    provider: Literal[
        ModelProvider.ANTHROPIC_COMPATIBLE, ModelProvider.OLLAMA, ModelProvider.LLAMACPP
    ] = ModelProvider.ANTHROPIC_COMPATIBLE
    auth_token_ref: str = ""
    auth_token_env: str = ""
    auth_directory: str = ""
    environment_names: tuple[str, ...] = MODEL_ENVIRONMENT

    @model_validator(mode="after")
    def _connection(self):
        if self.provider in LOCAL_PROVIDERS and not self.base_url:
            raise ValueError("a local inference provider requires its server URL and model")
        if self.auth_token_ref and self.auth_token_env:
            raise ValueError("select a credential reference or a token environment variable")
        if self.base_url:
            if self.base_url.username or self.base_url.password or self.base_url.query or self.base_url.fragment:
                raise ValueError("backend URL cannot contain credentials, a query or a fragment")
            if not self.model:
                raise ValueError("a compatible backend requires an explicit model")
            if self.auth_directory:
                raise ValueError("compatible backends use token references or environment authentication")
        return self


class ClaudeSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    backend: str = "default"
    backends: dict[str, ClaudeBackend] = Field(default_factory=lambda: {"default": ClaudeBackend()})
