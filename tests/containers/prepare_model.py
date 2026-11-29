"""Prepare pinned test weights with Ollama's SDK and retain the server's actual capacity."""

import json
import os
from pathlib import Path

import ollama
from dastlib.domain.claude_models import ClaudeBackend
from dastlib.model_capabilities import context_environment


def main():
    model = os.environ["DAST_LIVE_MODEL"]
    expected = os.environ["DAST_LIVE_MODEL_DIGEST"]
    backend = ClaudeBackend(provider="ollama", base_url=os.environ["ANTHROPIC_BASE_URL"], model=model)
    with ollama.Client(host=str(backend.base_url), headers={"Authorization": "Bearer local"},
                       follow_redirects=False, trust_env=False) as client:
        installed = {item.model: item for item in client.list().models}
        if model not in installed:
            print(f"Pulling the pinned test model {model}", flush=True)
            client.pull(model, stream=False)
            installed = {item.model: item for item in client.list().models}
        actual = installed.get(model)
        if actual is None or actual.digest != expected:
            raise RuntimeError("Test model digest differs from the pin; acceptance cannot use changed weights")
    capacity = context_environment(backend, token="")
    evidence = {"model": model, "digest": expected, "cli_context_environment": capacity}
    Path("/artifacts/backend.json").write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps(evidence), flush=True)


if __name__ == "__main__":
    main()
