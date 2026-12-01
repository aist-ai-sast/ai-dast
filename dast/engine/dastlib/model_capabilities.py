"""Ask the selected provider for its effective capacity; never guess a model's limits."""

from pydantic import BaseModel, Field, ValidationError

from dastlib.domain.claude_models import ClaudeBackend, ModelProvider


def context_environment(backend: ClaudeBackend, *, token: str) -> dict[str, str]:
    if backend.provider == ModelProvider.OLLAMA:
        capacity = _ollama_capacity(backend, token)
    elif backend.provider == ModelProvider.LLAMACPP:
        capacity = _llamacpp_capacity(backend, token)
    else:
        return {}
    return {"CLAUDE_CODE_MAX_CONTEXT_TOKENS": str(capacity)}


def _ollama_capacity(backend, token):
    # The official SDK owns Ollama's transport and response models. No prompt, weights download,
    # context override or sampling option is sent while loading the configured model.
    import httpx
    import ollama

    try:
        with ollama.Client(
            host=str(backend.base_url), headers={"Authorization": f"Bearer {token or 'local'}"},
            follow_redirects=False, trust_env=False,
        ) as client:
            names = {item.model for item in client.list().models}
            model = next((name for name in (backend.model, backend.model + ":latest") if name in names), None)
            if model is None:
                raise ValueError("the selected Ollama model is not installed on its server")
            client.generate(model=model, stream=False)
            loaded = next((item for item in client.ps().models if item.model == model), None)
    except (httpx.HTTPError, ollama.ResponseError, ConnectionError):
        # A gateway error body can echo authentication. Report the operation, not that body.
        raise ValueError("the selected Ollama backend could not report its running model capacity") from None
    if loaded is None or not loaded.context_length or loaded.context_length <= 0:
        raise ValueError("Ollama did not report the model's effective context window; no limit was guessed")
    return loaded.context_length


class _GenerationCapacity(BaseModel):
    n_ctx: int = Field(gt=0, strict=True)


class _LlamaCppProperties(BaseModel):
    default_generation_settings: _GenerationCapacity


class _ServedModel(BaseModel):
    id: str
    aliases: tuple[str, ...] = ()


class _ServedModels(BaseModel):
    data: tuple[_ServedModel, ...]


def _llamacpp_capacity(backend, token):
    """Read the selected server's allocated context, not the GGUF training maximum."""
    import httpx

    try:
        with httpx.Client(
            base_url=str(backend.base_url), headers={"Authorization": f"Bearer {token or 'local'}"},
            follow_redirects=False, trust_env=False, timeout=None,
        ) as client:
            response = client.get("v1/models")
            response.raise_for_status()
            models = _ServedModels.model_validate_json(response.content)
            if not any(backend.model in (model.id, *model.aliases) for model in models.data):
                raise ValueError("the selected llama.cpp model is not served by its endpoint")
            response = client.get("props", params={"model": backend.model, "autoload": "false"})
            response.raise_for_status()
            properties = _LlamaCppProperties.model_validate_json(response.content)
    except (httpx.HTTPError, ValidationError):
        raise ValueError("the selected llama.cpp backend could not report its effective model capacity") from None
    return properties.default_generation_settings.n_ctx
