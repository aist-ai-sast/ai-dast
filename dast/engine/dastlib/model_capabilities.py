"""Ask the selected provider for its effective capacity; never guess a model's limits."""

from pydantic import AliasChoices, BaseModel, Field, JsonValue, ValidationError

from dastlib.domain.claude_models import ClaudeBackend, ModelProvider


def context_environment(backend: ClaudeBackend, *, token: str) -> dict[str, str]:
    if backend.provider == ModelProvider.OLLAMA:
        capacity = _ollama_capacity(backend, token)
    elif backend.provider == ModelProvider.LLAMACPP:
        capacity = _llamacpp_capacity(backend, token)
    elif backend.base_url:
        capacity = _listed_capacity(backend, token)
    else:
        capacity = None
    if capacity is None:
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
    #: The window under each name servers publish it: Anthropic's Models API, Kimi and OpenRouter, vLLM.
    #: Unvalidated here, so another model's odd entry cannot refuse the selected one.
    context: JsonValue = Field(
        default=None, validation_alias=AliasChoices("max_input_tokens", "context_length", "max_model_len"),
    )


class _ServedModels(BaseModel):
    data: tuple[_ServedModel, ...]


def _client(backend, token, **options):
    import httpx

    return httpx.Client(
        base_url=str(backend.base_url),
        headers={"Authorization": f"Bearer {token or 'local'}", "anthropic-version": "2023-06-01"},
        follow_redirects=False, **options,
    )


def _served_models(response):
    response.raise_for_status()
    return _ServedModels.model_validate_json(response.content).data


def _llamacpp_capacity(backend, token):
    """Read the selected server's allocated context, not the GGUF training maximum."""
    import httpx

    try:
        with _client(backend, token, trust_env=False, timeout=None) as client:
            models = _served_models(client.get("v1/models"))
            if not any(backend.model in (model.id, *model.aliases) for model in models):
                raise ValueError("the selected llama.cpp model is not served by its endpoint")
            response = client.get("props", params={"model": backend.model, "autoload": "false"})
            response.raise_for_status()
            properties = _LlamaCppProperties.model_validate_json(response.content)
    except (httpx.HTTPError, ValidationError):
        raise ValueError("the selected llama.cpp backend could not report its effective model capacity") from None
    return properties.default_generation_settings.n_ctx


#: Longest wait for each network step of the model listing request.
_LISTING_TIMEOUT_SECONDS = 30


def _listed_capacity(backend, token):
    """The window the server's model listing states, or None when it has no listing or states none for this model."""
    import httpx

    try:
        # The environment's proxy applies, as it does to the CLI's own requests to this server.
        with _client(backend, token, timeout=_LISTING_TIMEOUT_SECONDS) as client:
            response = client.get("v1/models")
            if response.status_code in (httpx.codes.NOT_FOUND, httpx.codes.METHOD_NOT_ALLOWED):
                return None
            models = _served_models(response)
    except (httpx.HTTPError, ValidationError):
        # A gateway error body can echo authentication. Report the operation, not that body.
        raise ValueError("the selected compatible backend could not report its model listing") from None
    stated = next((model.context for model in models if model.id == backend.model), None)
    return stated if isinstance(stated, int) and stated > 0 else None
