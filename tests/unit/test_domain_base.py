"""The vocabulary every artifact model is built on, and the two properties it exists to hold.

Filed here rather than with any one artifact's tests, because `domain_base` belongs to none of them: after the
sweep fifteen modules read their tolerance from it, and a defect here is a defect in all of them.

The properties: every key an artifact carries survives being read, and reading tolerates junk rather than
refusing it. Each case below is one member of that contract, because a tolerance rule whose members are each
individually green is how the previous shape of this module passed while it would have emptied four fields in a
module it had not reached yet.
"""

import pytest
from dastlib.domain import domain_base as domain


class Entry(domain.ArtifactModel):
    """A row model, standing in for the real ones so a case is not tied to one artifact's fields."""

    name: domain.Text = ""


class Holder(domain.ArtifactModel):
    """A model carrying one field of every kind the vocabulary declares."""

    title: domain.Text = ""
    enabled: domain.Flag = False
    tally: domain.Count = 0
    rows: domain.Rows[Entry] = []
    names: domain.Texts = []


def test_an_entry_that_carries_no_field_is_dropped_rather_than_written():
    """An empty entry is worse than no entry, so a list field must not keep one.

    An empty `SourceReference` in a run's `sources[]` reads downstream as a source with no repository, which
    change analysis then attributes findings against; an empty dependency reads as a dependency env-prep has to
    stand up and cannot name. Both arrive the same way — an agent writes a malformed row, or engine code
    pre-converts one — and the model is the only place that can recognise the second, because a pre-converted
    row is already a valid, empty model by the time any list sees it.
    """
    assert Holder.model_validate({"rows": [{}, {"name": "real"}]}).model_dump(by_alias=True, exclude_unset=True)[
        "rows"
    ] == [{"name": "real"}]

    pre_converted = Holder(rows=[Entry.model_validate("junk"), Entry.model_validate({"name": "real"})])
    assert pre_converted.model_dump(by_alias=True, exclude_unset=True)["rows"] == [{"name": "real"}], (
        "a row a caller pre-converted from junk was written as an empty entry"
    )


def test_an_entry_that_says_only_something_this_code_does_not_model_is_kept():
    """The empty-entry rule drops what carries nothing, not what carries something unfamiliar.

    An agent adds a field to a row before this code models it — the ordinary order of events here. Dropping such
    a row would lose the whole entry rather than one key, which is the opposite of what the rule is for.
    """
    written = Holder.model_validate({"rows": [{"written_by_a_newer_agent": "keep me"}]}).model_dump(
        by_alias=True, exclude_unset=True
    )

    assert written["rows"] == [{"written_by_a_newer_agent": "keep me"}]


def test_a_list_field_parameterised_with_a_scalar_is_refused_when_the_model_is_defined():
    """`Rows[str]` would answer `[]` for every input, so it fails at definition instead.

    That is not a hypothetical: the design this vocabulary replaced filtered every string row out of a
    finding's `impact` and `references`, so they vanished from reports with no error. A list of strings is
    `Texts`. Checked at definition because nothing static runs over this repository, and reading an artifact
    may not raise — so an engine defect has to surface at import.
    """
    with pytest.raises(TypeError, match="Rows is for lists of models"):

        class Wrong(domain.ArtifactModel):
            impact: domain.Rows[str] = []

    with pytest.raises(TypeError, match="Rows is for lists of models"):

        class AlsoWrong(domain.ArtifactModel):
            rows: domain.Rows[dict] = []

    # Wrapping it hides the validators from `field.metadata`, so a check that read only the top level would go
    # quiet on exactly the shape the wrapping hides — the tolerance stops applying and nothing says so.
    with pytest.raises(TypeError, match="Rows is for lists of models"):

        class WrappedInAUnion(domain.ArtifactModel):
            rows: domain.Rows[str] | None = None

    with pytest.raises(TypeError, match="Rows is for lists of models"):

        class NestedInAList(domain.ArtifactModel):
            rows: list[domain.Rows[str]] = []


def test_a_list_of_strings_tolerates_what_an_agent_wrote_without_deciding_what_a_blank_means():
    """`Texts` coerces and never raises; whether a blank entry is meaningful is the field's own policy.

    `diff_paths` treats a blank as absent, because a blank scopes a run's git diff to the repository root — the
    opposite of scoping it. A finding's `references` has no such consequence. So the tolerance is here and the
    policy composes on top of it, per field.
    """
    assert Holder.model_validate({"names": ["a", None, 3, ""]}).names == ["a", "", "3", ""]
    assert Holder.model_validate({"names": "not a list"}).names == []


def test_a_value_the_engine_cannot_use_costs_that_value_and_never_the_artifact():
    """Each member of the tolerance contract, asserted separately.

    Stated one per line because the members share a condition: `None` alone satisfies the first arm of the text
    guard, so the arm that turns a structured value into `""` is deletable with a green suite unless a case
    passes a structure. That is how the previous shape of this module passed with half its contract unpinned.
    """
    assert Holder.model_validate("not a mapping at all").title == ""
    assert Holder.model_validate(None).title == ""
    assert Holder.model_validate({"title": None}).title == ""
    assert Holder.model_validate({"title": {"localised": "x"}}).title == ""
    assert Holder.model_validate({"title": ["a", "b"]}).title == ""
    assert Holder.model_validate({"title": 42}).title == "42"
    # A falsy scalar answers "", because the callers branch on truthiness: `change_intelligence` reads "no
    # commit was pinned" from a falsy commit, so a `0` arriving truthy makes it diff against a commit named zero.
    assert Holder.model_validate({"title": 0}).title == ""
    assert Holder.model_validate({"tally": None}).tally == 0
    assert Holder.model_validate({"tally": "7"}).tally == 7
    assert Holder.model_validate({"tally": "many"}).tally == 0
    # `True` counts as no tally rather than as one: a flag written where a count belongs is a mistake, and
    # reading it as 1 would make a run report one finding of a status it never recorded.
    assert Holder.model_validate({"tally": True}).tally == 0
    assert Holder.model_validate({"enabled": "yes"}).enabled is True
    assert Holder.model_validate({"enabled": ""}).enabled is False
    assert Holder.model_validate({"rows": {"name": "an object where a list belongs"}}).rows == []


def test_a_key_this_code_does_not_model_is_written_back_unchanged():
    """The property the whole base rests on, asserted on its own rather than through an artifact."""
    payload = {"title": "t", "attack_surface_notes": {"ports": [7001], "via": "relay"}}

    assert Holder.model_validate(payload).model_dump(by_alias=True, exclude_unset=True) == payload


def test_an_artifact_only_writes_the_keys_it_arrived_with():
    """`exclude_unset`, not `exclude_defaults`: a key an artifact wrote means something by being there.

    Dropping a key because its value happens to equal a default rewrites the file into a different one —
    measured against the recorded artifacts, that dropped four keys they explicitly carry.
    """
    assert Holder.model_validate({"title": "", "names": []}).model_dump(by_alias=True, exclude_unset=True) == {
        "title": "",
        "names": [],
    }
    assert Holder.model_validate({}).model_dump(by_alias=True, exclude_unset=True) == {}
    assert Holder().model_dump(by_alias=True, exclude_unset=True) == {}


def test_a_field_declared_omit_when_blank_is_written_only_when_it_says_something_at_every_level():
    """`OmitWhenBlank`, asserted on a nested row as well as on the top-level model, and on a list field.

    Both levels, because a nested row is written by pydantic itself and never passes through its own
    `to_dict` — so a rule applied inside `to_dict` holds for a decision trace and silently stops holding for the
    trace's own flow steps, which is where the callers name every field.
    """

    class Step(domain.ArtifactModel):
        why: domain.Text = ""
        observed: domain.OmitWhenBlank[domain.Text] = ""

    class Trace(domain.ArtifactModel):
        verdict: domain.Text = ""
        ruled_out: domain.OmitWhenBlank[domain.Text] = ""
        flow: domain.Rows[Step] = []
        endpoints: domain.OmitWhenBlank[domain.Texts] = []

    written = Trace(verdict="vuln", ruled_out="", endpoints=[], flow=[Step(why="proof", observed="")]).model_dump(
        by_alias=True, exclude_unset=True
    )

    assert written == {"verdict": "vuln", "flow": [{"why": "proof"}]}
    assert (
        Trace(verdict="vuln", ruled_out="an alternative").model_dump(by_alias=True, exclude_unset=True)["ruled_out"]
        == "an alternative"
    )
    # A field with no marker keeps its blank value, or the declaration would mean nothing.
    assert Trace(verdict="").model_dump(by_alias=True, exclude_unset=True) == {"verdict": ""}


def test_no_two_instances_share_a_default():
    """Pydantic copies a field default per instance, which is what makes every subclass's bare `= []` safe.

    Asserted rather than assumed, because the stdlib-dataclass rule is the opposite — a bare list default there
    is one object handed to every instance — and this base is what fifteen modules copy. If this ever stopped
    holding, every list field in the layer would share one list.
    """
    first, second = Holder(), Holder()

    assert first.rows is not second.rows
    assert first.names is not second.names
    first.rows.append(Entry(name="local"))
    assert second.rows == []
    assert Holder().rows == []
