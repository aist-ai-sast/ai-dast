"""Target-spec facts that bind a run's authority."""

from __future__ import annotations

AUTHORIZATION_SPEC_PATHS = (
    "environments",
    "integration.enabled",
    "integration.scenarios",
    "integration.autonomous",
    "auth.accounts",
    "auth.methods",
    "repos",
    "schema_urls",
    "scenario_type",
    "required_checks",
    "sources",
    "source_pin",
    "build",
)

RUN_WRITABLE_SPEC_PATHS = (
    "auth.accounts[].description",
    "auth.accounts[].provisioned",
    "auth.accounts[].role",
)

_CONTAINER = object()
_DECLARED = object()
LIST_ITEM = object()
_MISSING = object()


def _flatten_spec(payload, path=()):
    """Flatten a spec while retaining containers and list positions."""
    flat = {}
    if isinstance(payload, dict):
        for key, value in payload.items():
            flat.update(_flatten_spec(value, (*path, key)))
        flat[(*path, _CONTAINER)] = _DECLARED
    elif isinstance(payload, list):
        for index, value in enumerate(payload):
            flat.update(_flatten_spec(value, (*path, index)))
        flat[(*path, _CONTAINER)] = len(payload)
    else:
        flat[path] = payload
    return flat


def _entry_segments(entry):
    segments = []
    for chunk in entry.split("."):
        name, _, brackets = chunk.partition("[")
        if name:
            segments.append(name)
        segments.extend(LIST_ITEM for _ in range(brackets.count("]")))
    return tuple(segments)


def _path_matches(path, segments):
    if len(path) < len(segments):
        return False
    return all(
        actual is not _CONTAINER
        and (LIST_ITEM is expected) == isinstance(actual, int)
        and (expected is LIST_ITEM or actual == expected)
        for actual, expected in zip(path, segments, strict=False)
    )


def _path_text(path, *, collapse_indices=False):
    rendered = ""
    for segment in path:
        if isinstance(segment, int):
            rendered += "[]" if collapse_indices else f"[{segment}]"
        else:
            rendered += ("." if rendered else "") + segment
    return rendered


_RUN_WRITABLE_SEGMENTS = tuple(_entry_segments(entry) for entry in RUN_WRITABLE_SPEC_PATHS)


def authorization_paths(scenario_paths):
    return tuple(sorted({*AUTHORIZATION_SPEC_PATHS, *scenario_paths}))


def _binds_authority(path, *, is_container, authorization_segments):
    if any(_path_matches(path, segments) for segments in _RUN_WRITABLE_SEGMENTS):
        return False
    if any(_path_matches(path, segments) for segments in authorization_segments):
        return True
    return is_container and any(
        len(segments) > len(path) and _path_matches(path, segments[: len(path)]) for segments in authorization_segments
    )


def _belongs_to_added_or_removed_item(path, armed, current):
    for position, segment in enumerate(path):
        if not isinstance(segment, int):
            continue
        count_path = (*path[:position], _CONTAINER)
        armed_count = armed.get(count_path, 0)
        current_count = current.get(count_path, 0)
        if armed_count != current_count and segment >= min(armed_count, current_count):
            return True
    return False


def authorization_facts_changed(baseline_payload, current_payload, *, scenario_paths):
    """Return authorising paths whose armed and current values differ."""
    authorization_segments = tuple(_entry_segments(entry) for entry in authorization_paths(scenario_paths))
    armed = _flatten_spec(baseline_payload or {})
    current = _flatten_spec(current_payload or {})
    changed = {path for path in set(armed) | set(current) if armed.get(path, _MISSING) != current.get(path, _MISSING)}
    reported = set()
    containers = {}
    for path in changed:
        is_container = bool(path) and path[-1] is _CONTAINER
        base = path[:-1] if is_container else path
        if _belongs_to_added_or_removed_item(base, armed, current) or not _binds_authority(
            base,
            is_container=is_container,
            authorization_segments=authorization_segments,
        ):
            continue
        rendered = _path_text(base)
        if not is_container:
            reported.add(rendered)
            continue
        sized = isinstance(armed.get(path), int) or isinstance(current.get(path), int)
        containers[rendered] = f"{rendered}[] (item added or removed)" if sized else f"{rendered} (declared or removed)"
    reported.update(
        line
        for rendered, line in containers.items()
        if not any(other != rendered and other.startswith(rendered) for other in reported)
    )
    return sorted(reported)


authorization_paths.__module__ = "dastlib.registry.targets"
authorization_facts_changed.__module__ = "dastlib.registry.targets"
