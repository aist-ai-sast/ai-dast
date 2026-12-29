"""Conditional reads, and the response facts apiflask's own decorators cannot carry.

`@app.doc(responses=...)` documents a status and its description but drops `headers`, and the
rate limits are the limiter's to know rather than a route's to restate. Both are therefore added
through `spec_processor`, apiflask's supported hook — but each is read off the view it describes,
so nothing here is a list of endpoints that a rename could leave behind.
"""

import functools

from flask import Response

from dastlib.gateway import responses

#: What flask-limiter sets on a view it wrapped. There is no public reader for "is this view rate
#: limited", and the alternative — a list of the routes that are — would be a copy of the
#: decorators to drift from.
_LIMITER_MARKER = "__wrapper-limiter-instance"

#: Set on a view by `conditional_read`, naming what its entity tag covers.
_CONDITIONAL_ATTRIBUTE = "_dast_conditional_read"
_BINARY_REQUEST_ATTRIBUTE = "_dast_binary_request"
_MULTIPART_REQUEST_ATTRIBUTE = "_dast_multipart_request"

CONTRACT_COMPATIBILITY = (
    "Adding a vocabulary value, an action, a field or an icon token is additive and requires no "
    "consumer change: a consumer renders what it is sent and falls back to a neutral mark for an "
    "icon token it lacks and to read-only for a field type it does not know. A value can also be "
    "removed or renamed under the same contract_version, because engine and consumer are released "
    "together. The queue descriptor at "
    "GET /integrations/v2/runs/{run_id}/queue/descriptor carries the whole vocabulary, so a client "
    "holds none of it: cache it against descriptor_digest and re-fetch when the queue page reports "
    "a different one. The check-skill enum an edit advertises is capped; a longer directory is "
    "truncated rather than streamed."
)

_ETAG_HEADER = {
    "schema": {"type": "string"},
    "description": "An opaque entity tag over {what}, compared verbatim. It covers the whole body, "
                   "so a quiet ledger does not imply a stable tag.",
}

_IF_NONE_MATCH = {
    "in": "header",
    "name": "If-None-Match",
    "required": False,
    "schema": {"type": "string"},
    "description": "The ETag of a previous read of this same URL. When it still matches, the "
                   "answer is 304 with no body. The tag is opaque: nothing may be parsed out of it.",
}

_RATE_LIMITED_RESPONSE = {
    "description": "Rate limited. `Retry-After` carries the seconds until the window reopens.",
    "headers": {
        "Retry-After": {
            "schema": {"type": "integer"},
            "description": "Seconds to wait before asking again.",
        },
    },
}


def conditional_read(what: str):
    """Serve this GET conditionally, and declare that in the contract. One act, not two.

    The decorator wraps the view in `responses.conditional`, so a route cannot publish an ETag and
    a 304 it never produces, nor serve them undeclared. `what` is the phrase the contract uses to
    say what the tag covers.
    """
    def decorate(view):
        @functools.wraps(view)
        def served(*args, **kwargs):
            answer = view(*args, **kwargs)
            # A refusal is already a finished response; only a body is tagged.
            return answer if isinstance(answer, Response) else responses.conditional(answer)

        setattr(served, _CONDITIONAL_ATTRIBUTE, what)
        return served
    return decorate


def _marked(app, attribute):
    """Operation ids of the views carrying `attribute`, with what each one carries."""
    return {
        view._spec["operation_id"]: getattr(view, attribute)
        for view in app.view_functions.values()
        if hasattr(view, attribute) and view._spec["operation_id"]
    }


def binary_request(view):
    """Declare an unparsed streaming body alongside independently validated query metadata."""
    setattr(view, _BINARY_REQUEST_ATTRIBUTE, True)
    return view


def multipart_request(view):
    """Declare a JSON command accompanied by an ordered list of file parts."""
    setattr(view, _MULTIPART_REQUEST_ATTRIBUTE, True)
    return view


def declare_response_contract(spec, *, app, limiter):
    """Add the headers and the rate-limit answers to the generated document."""
    rate_limited = set(_marked(app, _LIMITER_MARKER))
    if not rate_limited:
        raise RuntimeError(f"no view carries {_LIMITER_MARKER}: the rate limits cannot be declared")
    conditional = _marked(app, _CONDITIONAL_ATTRIBUTE)
    binary_inputs = _marked(app, _BINARY_REQUEST_ATTRIBUTE)
    multipart_inputs = _marked(app, _MULTIPART_REQUEST_ATTRIBUTE)
    # The component apiflask was configured to render every other refusal into, so renaming the
    # schema class moves this reference with it.
    error_body = {"application/json": {
        "schema": {"$ref": f"#/components/schemas/{app.config['HTTP_ERROR_SCHEMA'].__name__}"}}}
    if not conditional:
        raise RuntimeError("no view is marked `conditional_read`: the 304 answers cannot be declared")

    for operations in spec["paths"].values():
        for operation in operations.values():
            identity = operation["operationId"]
            if identity in multipart_inputs:
                operation["requestBody"]["content"]["multipart/form-data"] = {"schema": {
                    "type": "object", "required": ["command"], "properties": {
                        "command": {"type": "string", "description": "JSON-encoded command"},
                        "attachments": {"type": "array", "items": {"type": "string", "format": "binary"}},
                    },
                }}
            if identity in binary_inputs:
                operation["requestBody"] = {"required": True, "content": {
                    "application/octet-stream": {"schema": {"type": "string", "format": "binary"}},
                }}
            if identity in rate_limited:
                operation["responses"]["429"] = {**_RATE_LIMITED_RESPONSE, "content": error_body}
            if identity not in conditional:
                continue
            operation.setdefault("parameters", []).append(dict(_IF_NONE_MATCH))
            operation["responses"]["200"]["headers"] = {
                "ETag": {**_ETAG_HEADER,
                         "description": _ETAG_HEADER["description"].format(what=conditional[identity])},
            }
            operation["responses"]["304"] = {"description": "Not modified: the entity tag still matches."}
    return spec
