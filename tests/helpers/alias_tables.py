"""One walk over a domain module's aliased fields, instantiated per module with that module's own spellings.

Split from the first module's test file because the sweep gives every converted module the same walk and a
different table. The walk is duplication; the table is not — it is the only statement of the on-disk spellings
that does not come from the code, which is what makes a renamed alias fail. A shared table assembled from
`model_fields` would be derived from the code again, and a rename would satisfy it.

Why the walk is needed at all: a round trip cannot catch a dropped or renamed alias. `extra="allow"` retains
the de-aliased key and writes it straight back, so the artifact is byte-identical while the attribute the
engine branches on is empty.
"""

from typing import Any, get_args


def assert_alias_table(base, models, expected):
    """Assert each model's aliased fields map both ways, and that the set is exactly `expected`.

    `base` is `ArtifactModel`, passed in so the helper needs no import of its own — it is what tells a nested
    model apart from any other annotation while probing.

    `expected` is a list of `"Model.field<-alias"` strings, written out. A count would survive a rename and
    survive dropping one alias while adding another; a literal list names what vanished.
    """
    checked = []
    for model in models:
        for name, field in model.model_fields.items():
            if not field.alias or field.alias == name:
                continue
            value, read_sentinel = _probe_for(base, model, field)

            read = model.model_validate({field.alias: value})

            assert read_sentinel(getattr(read, name)) == "sentinel", (
                f"{model.__name__}.{name} does not read the on-disk key {field.alias!r}"
            )
            written = read.model_dump(by_alias=True, exclude_unset=True)
            assert field.alias in written, (
                f"{model.__name__} wrote {name!r} under a key the readers do not look for: {sorted(written)}"
            )
            assert name not in written, (
                f"{model.__name__} wrote the field name {name!r} instead of the on-disk key {field.alias!r}"
            )
            checked.append(f"{model.__name__}.{name}<-{field.alias}")

    assert sorted(checked) == sorted(expected), f"the aliased fields these models declare changed: {sorted(checked)}"


def _a_text_key_of(model):
    """The on-disk key of a text field on `model`, to carry a sentinel into a nested payload.

    Raises rather than answering `None`: a model with no text field would otherwise build `{None: sentinel}`
    and die on a bare `StopIteration` with nothing naming the model.
    """
    for name, field in model.model_fields.items():
        if field.annotation is str:
            return field.alias or name
    raise AssertionError(f"{model.__name__} has no text field to carry a probe; the walk needs one")


def _read_back(model, key):
    """A reader for the sentinel, given the on-disk key it was written under."""
    name = next(n for n, f in model.model_fields.items() if (f.alias or n) == key)
    return lambda value: getattr(value, name)


def _probe_for(base, model, field):
    """(payload value, how to read the sentinel back) for a field of any kind the vocabulary declares.

    Raises on an annotation it has no probe for, deliberately: a walk that skipped an unfamiliar field shape
    would be worse than no walk, because it would report success over the fields it understood.
    """
    annotation = field.annotation
    if annotation is str or annotation is Any:
        return "sentinel", lambda value: value
    if isinstance(annotation, type) and issubclass(annotation, base):
        key = _a_text_key_of(annotation)
        return {key: "sentinel"}, lambda value: _read_back(annotation, key)(value)
    entry_types = get_args(annotation)
    item = entry_types[0] if entry_types else None
    if isinstance(item, type) and issubclass(item, base):
        key = _a_text_key_of(item)
        return [{key: "sentinel"}], lambda value: _read_back(item, key)(value[0])
    if item is str:
        return ["sentinel"], lambda value: value[0]
    raise AssertionError(
        f"no probe for {model.__name__}.{field.alias or ''} annotated {annotation!r}; the walk would skip it"
    )
