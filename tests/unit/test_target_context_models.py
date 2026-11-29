"""What a run keeps about the target it tested, and what it costs to lose any of it.

`snapshot` writes `target-context.json` once; the check plan, change analysis, the audit and the report all
read it afterwards. So the property that matters most is not any single field — it is that reading the file and
writing it back yields the same file. A key this code has never heard of still means something to the agent
that wrote it and to the human reading the report, and a run whose context silently shrinks on the way through
cannot be audited against what it actually tested.

Every payload is stated in the test, spelled with the on-disk aliases `snapshot` writes, so a renamed alias or
a nested model that stops decoding fails a case rather than passing on whatever a run happened to produce.
"""

from dastlib.domain import (
    domain_base,
    target_context_models as target_context_models_mod,
)

from tests.helpers.alias_tables import assert_alias_table

#: One on-disk context with every nested block a run can carry, spelled with the aliases `snapshot` writes:
#: an AWS block with images, source rows under `sources`, dependencies under `depends_on`, and a pin block.
#: Stated here, not copied from a recorded run, so a renamed alias or a nested model that stops decoding
#: fails this case rather than passing on whatever a run happened to produce.
ON_DISK_CONTEXT = {
    "name": "toy-catalog",
    "environment": {"tier": "test", "host": "https://qa.acme.example.test"},
    "aws": {"account": "000000000000", "images": [{"service": "label-indexer"}]},
    "sources": [{"repo": "toy-labels", "path": "backend"}],
    "depends_on": [{"target": "palette-service", "why": "color definitions"}],
    "source_pin": {"repo": "toy-labels"},
}


def test_each_on_disk_key_reaches_the_attribute_the_engine_reads(isolated_dast):
    context = target_context_models_mod.TargetRuntimeContext.model_validate(ON_DISK_CONTEXT)

    assert context.name == "toy-catalog"
    assert context.product_family == ""
    assert context.environment.tier == "test"
    assert context.environment.host == "https://qa.acme.example.test"
    assert context.aws.account == "000000000000"
    assert context.aws.images[0].service == "label-indexer"
    assert context.sources[0].repo == "toy-labels"
    assert context.depends_on[0].target == "palette-service"
    assert context.source_pin.commit == ""


def test_a_context_an_agent_wrote_badly_is_read_rather_than_refused(isolated_dast):
    """A malformed value costs that value, never the run.

    These artifacts are produced by agents mid-run, and the run that follows plans its checks from what this
    returns. If reading raised, one bad key would take the whole context with it.
    """
    context_of = target_context_models_mod.TargetRuntimeContext.model_validate

    assert context_of("not a mapping at all").name == ""
    assert context_of(None).name == ""
    assert context_of({"name": None}).name == ""
    assert context_of({"name": 42}).name == "42"

    # A structured value in a field the engine needs as text answers "", not its Python repr — the repr
    # reached the rendered report, which is what makes this arm narrower than the extraction it replaced.
    assert context_of({"name": {"localised": "probe"}}).name == ""
    assert context_of({"environment": {"rules": ["full", "read-only"]}}).environment.rules == ""
    assert context_of({"name": {"localised": "probe"}}).model_dump(by_alias=True, exclude_unset=True) == {"name": ""}

    # A list arriving as an object yields no entries rather than one nonsense entry, and a nonsense entry
    # inside a real list is dropped: an empty source reads downstream as a source with no repository, which
    # change analysis would then attribute findings against.
    assert context_of({"sources": {"repo": "probe"}}).sources == []
    assert [s.repo for s in context_of({"sources": ["nonsense", {"repo": "probe"}]}).sources] == [
        "probe"
    ]


def test_a_key_this_code_has_never_heard_of_reaches_the_reader_unchanged(isolated_dast):
    """The escape hatch the round trip rests on, asserted on its own.

    An agent adds a field to an artifact before this code models it — that is the ordinary order of events
    here. The report and the audit are the readers; dropping the key would remove it from both with no error.
    """
    written_by_a_newer_agent = {
        "name": "probe-target",
        "attack_surface_notes": {"ports": [8123, 8124], "reachable_via": "local-preview"},
    }

    written_back = target_context_models_mod.TargetRuntimeContext.model_validate(written_by_a_newer_agent).model_dump(
        by_alias=True, exclude_unset=True
    )

    assert written_back == written_by_a_newer_agent


def test_a_context_built_from_model_instances_writes_every_list_it_was_given(isolated_dast):
    """`snapshot` builds this from instances, not payloads, and both lists must reach the file.

    The written artifact is what env-prep reads to stand up a dependency the checks need, and what the audit
    reads to tell whether that dependent surface was reachable when they ran. A filter that stops recognising
    a built model empties the list in the file with no error, so both lists are asserted here rather than
    incidentally by whichever other test happens to read one.
    """
    models = target_context_models_mod

    built = models.TargetRuntimeContext(
        name="toy-catalog",
        sources=[models.SourceReference(repo="toy-labels", path="backend", role="app")],
        depends_on=[models.DependencyReference(target="palette-service", why="color definitions")],
    )
    written = built.model_dump(by_alias=True, exclude_unset=True)

    assert written["sources"] == [{"repo": "toy-labels", "path": "backend", "role": "app"}]
    assert written["depends_on"] == [{"target": "palette-service", "why": "color definitions"}], (
        "the dependencies the target declares did not reach the written context, so env-prep would skip them"
    )


def test_a_pin_block_that_is_not_a_mapping_reads_as_an_unresolved_pin(isolated_dast):
    """`snapshot` and change analysis both read this model from a stored file, where the block may be
    anything the file holds, and neither may raise on the path that reports a run's attributed commit.
    """
    pins = target_context_models_mod.RuntimeSourcePin

    # A pin block that is not a mapping at all has to pass through rather than be indexed, otherwise
    # reading an artifact whose `source_pin` is a string raises on the path that must never raise.
    assert pins.model_validate("source_pin was written as a string").model_dump(by_alias=True, exclude_unset=True) == {}
    assert pins.model_validate(None).resolved_from == ""


def test_a_falsy_value_stays_falsy_so_no_pin_is_not_read_as_a_pin(isolated_dast):
    """A commit of `0` means no commit, not a commit named zero.

    `change_intelligence` decides whether to diff against the pinned commit or fall back to the source head by
    whether `source_pin.commit` is truthy. Coercing `0` to the string `"0"` makes it diff against a commit
    that does not exist, so the run's change analysis reports nothing changed.
    """
    models = target_context_models_mod

    assert models.RuntimeSourcePin.model_validate({"commit": 0}).commit == ""
    assert models.RuntimeSourcePin.model_validate({"commit": False}).commit == ""
    assert models.RuntimeSourcePin.model_validate({"commit": "abc123"}).commit == "abc123"


def test_a_flag_an_agent_wrote_as_text_is_read_rather_than_refused(isolated_dast):
    """`optional: "yes"` costs the precision, not the context.

    A dependency's `optional` flag decides whether env-prep treats a missing dependency as a blocker. If a
    non-boolean raised, one badly-written entry would take the whole target context with it.
    """
    dependency_of = target_context_models_mod.DependencyReference.model_validate

    assert dependency_of({"target": "db", "optional": "yes"}).optional is True
    assert dependency_of({"target": "db", "optional": ""}).optional is False
    assert dependency_of({"target": "db", "optional": None}).optional is False


def test_no_field_of_this_module_carries_an_alias(isolated_dast):
    """An alias is a second name for one fact, and nothing here has one.

    A round trip cannot catch a dropped alias: the de-aliased key is retained and written straight
    back, so the artifact stays byte-identical while the attribute goes empty. The table is the only
    statement of the spellings that does not come from the code, and an entry in it is a second name
    this module would then have to keep in step on both sides.
    """
    models = target_context_models_mod

    assert_alias_table(
        domain_base.ArtifactModel,
        [
            models.TargetRuntimeContext,
            models.RuntimeEnvironmentContext,
            models.AwsDeploymentContext,
            models.AwsImageContext,
            models.SourceReference,
            models.RuntimeSourcePin,
            models.DependencyReference,
        ],
        [],
    )
