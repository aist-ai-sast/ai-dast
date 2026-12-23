"""A loopback Anthropic-compatible server that answers only the model listing the engine reads capacity from."""

from contextlib import contextmanager

from tests.helpers.loopback_server import json_server


@contextmanager
def model_server(models, *, status=200):
    """Serve `models` as the listing; yield the base URL and the authorization header of each request."""
    seen = []

    def answer(path, headers):
        seen.append(headers.get("Authorization"))
        return (status if path == "/v1/models" else 404), {"data": models}

    with json_server(answer) as url:
        yield url, seen
