"""Publication exposes only complete approved data and preserves the revision a reader holds."""


import pytest
import yaml
from dastlib.registry.target_bundles import ActivationConflict, BundleInvalid, TargetBundleStore, read_bundle
from dastlib.registry.targets import list_target_names, load_target_spec
from dastlib.workflow.launch_authority import load_spec_for_run, seal_spec


def _draft(tmp_path, description="First revision"):
    source = tmp_path / "draft"
    source.mkdir(exist_ok=True)
    (source / "target.yaml").write_text(yaml.safe_dump({"name": "example", "description": description}))
    (source / "setup.md").write_text(description)
    return source


def test_prepare_does_not_publish_and_activation_retains_old_bundle(tmp_path):
    store = TargetBundleStore(tmp_path / "instance", validate=lambda payload: [])
    first = store.prepare(_draft(tmp_path))
    assert list_target_names(str(store.active)) == []
    original = store.activate(first, expected_revision=None)
    assert load_target_spec(str(store.active), "example").description == "First revision"

    second = store.prepare(_draft(tmp_path, "New revision"))
    assert load_target_spec(str(store.active), "example").description == "First revision"
    store.activate(second, expected_revision=first.revision)
    assert load_target_spec(str(store.active), "example").description == "New revision"
    assert (original / "setup.md").read_text() == "First revision"
    assert read_bundle(original).revision == first.revision
    assert store.prepare(_draft(tmp_path, "New revision")) == second
    assert store.activate(second, expected_revision=first.revision) == store.active.joinpath("example").resolve()
    with pytest.raises(ActivationConflict):
        store.activate(first, expected_revision=None)
    store.activate(first, expected_revision=second.revision)
    assert load_target_spec(str(store.active), "example").description == "First revision"


def test_active_catalog_remains_readable_at_a_different_mount_path(tmp_path):
    store = TargetBundleStore(tmp_path / "host-volume", validate=lambda payload: [])
    manifest = store.prepare(_draft(tmp_path))
    store.activate(manifest, expected_revision=None)
    pinned = load_target_spec(str(store.active), "example")
    seal_spec(str(store.root / "runs"), "move-instance", pinned.to_dict(), bundle=pinned.bundle)
    replacement = store.prepare(_draft(tmp_path, "Replacement after admission"))
    store.activate(replacement, expected_revision=manifest.revision)
    mounted = tmp_path / "container-volume"
    store.root.rename(mounted)
    spec = load_target_spec(str(mounted / "active"), "example")
    assert spec.description == "Replacement after admission"
    held = load_spec_for_run(str(mounted / "runs"), "move-instance", "example",
                             load_spec=lambda name: load_target_spec(str(mounted / "active"), name))
    assert held.description == "First revision"
    assert held.bundle.verify().revision == manifest.revision
    seal_spec(str(mounted / "runs"), "move-instance", held.to_dict(), bundle=held.bundle)


@pytest.mark.parametrize("mutation", ["edit", "add", "delete", "symlink"])
def test_altered_revision_cannot_be_activated(tmp_path, mutation):
    store = TargetBundleStore(tmp_path / "instance", validate=lambda payload: [])
    manifest = store.prepare(_draft(tmp_path))
    revision = store.revisions / manifest.target / manifest.revision
    runbook = revision / "setup.md"
    if mutation == "edit":
        runbook.write_text("changed after approval")
    elif mutation == "add":
        (revision / "extra.md").write_text("unreviewed")
    elif mutation == "delete":
        runbook.unlink()
    else:
        runbook.unlink()
        runbook.symlink_to(tmp_path / "draft" / "setup.md")
    with pytest.raises(BundleInvalid):
        store.activate(manifest, expected_revision=None)
    assert list_target_names(str(store.active)) == []


def test_policy_refusal_and_escaping_names_never_publish(tmp_path):
    source = _draft(tmp_path)
    store = TargetBundleStore(tmp_path / "instance", validate=lambda payload: ["missing authenticated access"])
    with pytest.raises(BundleInvalid, match="missing authenticated access"):
        store.prepare(source)
    (source / "target.yaml").write_text(yaml.safe_dump({"name": "../outside"}))
    with pytest.raises(BundleInvalid, match="path component"):
        store.prepare(source)
    assert list_target_names(str(store.active)) == []
