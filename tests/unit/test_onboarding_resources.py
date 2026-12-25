"""Uploaded source belongs to its conversation and cannot escape extraction confinement."""

import io
import os
import tarfile
import zipfile
from contextlib import nullcontext

import pytest
from dastlib.domain.onboarding_models import OnboardingInput, OnboardingState
from dastlib.domain.onboarding_resources import ResourceKind, ResourceUploadCommand, ResourceUploadInput
from dastlib.onboarding.resources import ResourceStore, extract_source
from dastlib.onboarding.store import OnboardingConflict, OnboardingNotFound, OnboardingStore
from dastlib.secret_scrub import ProjectRedactor
from dastlib.source_archives import SourceArchiveInvalid


def _discard(resources, *, held=True):
    resources.discard_retired(exclusive=lambda _task_id: nullcontext(held))


def test_secret_intake_cleanup_preserves_live_inputs_and_recovers_after_cancellation(tmp_path, caplog):
    store = OnboardingStore(tmp_path / "control.sqlite", redactor=ProjectRedactor([], []))
    resources = ResourceStore(store)
    task = store.create("owner", "create", OnboardingInput(prompt="Investigate the supplied accounts"))

    def attach(task, request_id, kind, replaces=""):
        return resources.attach(task.owner, task.id, ResourceUploadCommand(
            request_id=request_id, expected_revision=task.revision,
            values=ResourceUploadInput(name="accounts.json", kind=kind, replaces=replaces)),
            io.BytesIO(b'{"member":{"password":"acceptance-password"}}'))

    first, task = attach(task, "first", ResourceKind.CREDENTIALS)
    second, task = attach(task, "replacement", ResourceKind.CREDENTIALS, first.id)
    document, task = attach(task, "document", ResourceKind.DOCUMENT)
    _discard(resources)
    assert not (resources.root / first.id).exists()
    assert resources.credential_records(task.owner, task.id, second.id)["member"]["password"] == "acceptance-password"
    claim = store.claim(lease_seconds=60)
    task = store.record_imported_credentials(claim, second, ("saved-account",))
    # Reconstruct the file owner after an interruption between the durable handoff and unlink.
    _discard(ResourceStore(store))
    assert not (resources.root / second.id).exists()
    third, task = attach(task, "cancelled-input", ResourceKind.CREDENTIALS)
    damaged = resources.root / first.id
    damaged.mkdir()
    retained = damaged / "unrelated"
    retained.write_text("Do not recursively remove a replaced intake entry")
    store.cancel(task.owner, task.id, "cancel", expected_revision=task.revision)
    _discard(ResourceStore(store))
    assert first.id in caplog.text and "cleanup will retry" in caplog.text
    assert retained.is_file()
    assert not (resources.root / third.id).exists()
    retained.unlink()
    damaged.rmdir()
    damaged.write_text("retired secret transfer")
    _discard(ResourceStore(store))
    assert not damaged.exists()
    assert resources.resolve(task.owner, task.id, document.id)[1].is_file()


def test_research_receives_a_snapshot_and_shared_links_cannot_redirect_reads(tmp_path):
    store = OnboardingStore(tmp_path / "control.sqlite", redactor=ProjectRedactor([], []))
    resources = ResourceStore(store)
    task = store.create("owner", "create", OnboardingInput(prompt="Read the application guide"))
    resource, task = resources.attach(
        task.owner, task.id,
        ResourceUploadCommand(request_id="guide", expected_revision=task.revision,
                              values=ResourceUploadInput(name="guide.txt", kind=ResourceKind.DOCUMENT)),
        io.BytesIO(b"Original application guide"),
    )
    mount, = resources.materialize(task, tmp_path / "inputs")
    shared = resources.root / resource.id
    shared.write_bytes(b"Changed after materialization")
    assert mount.source.read_bytes() == b"Original application guide"
    with pytest.raises(ValueError, match="checksum"):
        resources.materialize(task, tmp_path / "changed-inputs")
    shared.unlink()
    protected = tmp_path / "private-record"
    protected.write_text("Private host record")
    shared.symlink_to(protected)
    with pytest.raises(OSError):
        resources.materialize(task, tmp_path / "linked-inputs")
    shared.unlink()
    os.mkfifo(shared)
    with pytest.raises(ValueError, match="regular file"):
        resources.materialize(task, tmp_path / "pipe-inputs")
    assert protected.read_text() == "Private host record"


def test_attachment_retry_and_cross_task_reference_do_not_change_scope(tmp_path):
    store = OnboardingStore(tmp_path / "control.sqlite", redactor=ProjectRedactor([], []))
    task = store.create("owner", "create", OnboardingInput(prompt="Inspect a source archive"))
    other = store.create("owner", "other", OnboardingInput(prompt="Unrelated task"))
    resources = ResourceStore(store)
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as output:
        output.writestr("source/login.py", "def login(): pass")

    def attach(content):
        return resources.attach(
            task.owner,
            task.id,
            ResourceUploadCommand(
                request_id="upload",
                expected_revision=task.revision,
                values=ResourceUploadInput(name="source.zip", kind=ResourceKind.SOURCE),
            ),
            stream=io.BytesIO(content),
        )

    resource, updated = attach(archive.getvalue())
    repeated_resource, repeated = attach(archive.getvalue())
    assert repeated_resource == resource
    assert repeated == updated
    assert len(updated.messages) == 2
    with pytest.raises(OnboardingConflict):
        attach(b"changed")
    for owner, task_id in (("foreign-owner", task.id), (task.owner, other.id)):
        with pytest.raises(OnboardingNotFound):
            resources.resolve(owner, task_id, resource.id)
    mounts = resources.materialize(updated, tmp_path / "inputs")
    assert (mounts[0].source / "source/login.py").read_text() == "def login(): pass"
    assert mounts[0].resource.digest == resource.digest
    assert mounts[0].destination == f"/resources/{resource.id}"
    assert updated.messages[-1].resource_refs == (resource.id,)


@pytest.mark.parametrize("damage", ["text", "truncated-gzip", "damaged-bzip2", "encrypted-zip",
                                    "undecodable-name", "file-as-directory"])
def test_a_source_that_is_no_archive_reaches_research_as_received(tmp_path, damage):
    packed = io.BytesIO()
    if damage == "encrypted-zip":
        with zipfile.ZipFile(packed, "w") as output:
            output.writestr("app.py", "print('source')")
        content = bytearray(packed.getvalue())
        # The encryption bit of the local and of the central entry.
        content[content.index(b"PK\x03\x04") + 6] |= 1
        content[content.index(b"PK\x01\x02") + 8] |= 1
    elif damage in {"undecodable-name", "file-as-directory"}:
        with zipfile.ZipFile(packed, "w") as output:
            output.writestr("é", "a file")
            output.writestr("é/inside.py", "print('source')")
        content = packed.getvalue()
        if damage == "undecodable-name":
            content = content.replace("é".encode(), b"\xff\xfe")
    elif damage == "text":
        content = b"license key list"
    else:
        with tarfile.open(fileobj=packed, mode="w:gz" if damage == "truncated-gzip" else "w:bz2") as output:
            entry = tarfile.TarInfo("app.py")
            entry.size = 4_000_000
            output.addfile(entry, io.BytesIO(os.urandom(entry.size)))
        content = bytearray(packed.getvalue())
        if damage == "truncated-gzip":
            del content[len(content) // 2:]
        else:
            content[len(content) // 2:len(content) // 2 + 64] = bytes(64)
    store = OnboardingStore(tmp_path / "control.sqlite", redactor=ProjectRedactor([], []))
    resources = ResourceStore(store)
    task = store.create("owner", "create", OnboardingInput(prompt="Inspect this application"))
    _resource, task = resources.attach(task.owner, task.id, ResourceUploadCommand(
        request_id="source", expected_revision=task.revision,
        values=ResourceUploadInput(name="source.bin", kind=ResourceKind.SOURCE),
    ), io.BytesIO(bytes(content)))
    mount, = resources.materialize(task, tmp_path / "inputs")
    assert mount.source.read_bytes() == bytes(content)
    assert mount.destination.endswith("/source.bin")
    assert "archive" in mount.resource.problem


def test_removing_an_attachment_neither_starts_a_turn_nor_revives_what_it_replaced(tmp_path):
    store = OnboardingStore(tmp_path / "control.sqlite", redactor=ProjectRedactor([], []))
    resources = ResourceStore(store)
    task = store.create("owner", "create", OnboardingInput(prompt="Inspect this application"))

    def attach(task, request_id, replaces="", message=""):
        return resources.attach(task.owner, task.id, ResourceUploadCommand(
            request_id=request_id, expected_revision=task.revision,
            values=ResourceUploadInput(name=f"{request_id}.txt", kind=ResourceKind.DOCUMENT, replaces=replaces,
                                 message=message)), io.BytesIO(request_id.encode()))

    guide, task = attach(task, "guide", message="Start with the login chapter")
    assert "Start with the login chapter" in task.messages[-1].body and "guide.txt" in task.messages[-1].body
    revised, task = attach(task, "revised", replaces=guide.id)
    waiting = store.finish(store.claim(lease_seconds=60), message="Which role should be used?")

    def remove():
        return store.remove_resource(task.owner, task.id, "remove", expected_revision=waiting.revision,
                                     resource_id=revised.id)

    removed = remove()
    assert remove() == removed
    assert removed.state == OnboardingState.WAITING
    assert resources.for_task(removed) == ()
    assert store.claim(lease_seconds=60) is None
    _discard(resources, held=False)
    assert (resources.root / revised.id).exists(), "a turn was still reading it"
    _discard(resources)
    assert not (resources.root / revised.id).exists()
    with pytest.raises(OnboardingConflict):
        attach(removed, "late", replaces=revised.id)
    for gone in (guide, revised):
        with pytest.raises(OnboardingConflict, match="already replaced or removed"):
            store.remove_resource(task.owner, task.id, f"again-{gone.id}", expected_revision=removed.revision,
                                  resource_id=gone.id)
    with pytest.raises(OnboardingNotFound):
        store.remove_resource("foreign-owner", task.id, "foreign", expected_revision=1, resource_id=revised.id)


def test_replacing_an_invalid_archive_resumes_the_same_conversation(tmp_path):
    store = OnboardingStore(tmp_path / "control.sqlite", redactor=ProjectRedactor([], []))
    task = store.create("owner", "create", OnboardingInput(prompt="Inspect this application"))
    resources = ResourceStore(store)
    broken, task = resources.attach(
        task.owner,
        task.id,
        ResourceUploadCommand(
            request_id="broken",
            expected_revision=task.revision,
            values=ResourceUploadInput(name="source.zip", kind=ResourceKind.SOURCE),
        ),
        io.BytesIO(b"not an archive"),
    )
    assert resources.materialize(task, tmp_path / "first")[0].resource.problem
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as output:
        output.writestr("app.py", "print('real source')")
    replacement = ResourceUploadCommand(
        request_id="fixed",
        expected_revision=task.revision,
        values=ResourceUploadInput(name="fixed.zip", kind=ResourceKind.SOURCE, replaces=broken.id),
    )
    fixed, task = resources.attach(task.owner, task.id, replacement, io.BytesIO(archive.getvalue()))
    assert resources.attach(task.owner, task.id, replacement, io.BytesIO(archive.getvalue()))[1] == task
    mounts = resources.materialize(task, tmp_path / "second")
    assert len(mounts) == 1
    assert (mounts[0].source / "app.py").read_text() == "print('real source')"
    assert len(task.messages) == 3
    assert mounts[0].resource.id == fixed.id
    other = store.create("owner", "other", OnboardingInput(prompt="Another application"))
    with pytest.raises(OnboardingNotFound):
        resources.attach(
            other.owner,
            other.id,
            replacement.model_copy(update={"expected_revision": other.revision, "request_id": "cross-task"}),
            io.BytesIO(archive.getvalue()),
        )


@pytest.mark.parametrize("format_name", ["tar", "zip"])
def test_source_traversal_cannot_overwrite_a_sibling(tmp_path, format_name):
    protected = tmp_path / "protected"
    protected.write_text("keep")
    archive = tmp_path / f"source.{format_name}"
    if format_name == "zip":
        with zipfile.ZipFile(archive, "w") as output:
            output.writestr("../protected", "corrupted")
    else:
        with tarfile.open(archive, "w") as output:
            entry = tarfile.TarInfo("../protected")
            entry.size = len(b"corrupted")
            output.addfile(entry, io.BytesIO(b"corrupted"))
    with pytest.raises(SourceArchiveInvalid):
        extract_source(archive, tmp_path / "extracted")
    assert protected.read_text() == "keep"


def test_source_links_cannot_reach_host_files(tmp_path):
    archive = tmp_path / "source.tar"
    with tarfile.open(archive, "w") as output:
        link = tarfile.TarInfo("outside")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        output.addfile(link)
    with pytest.raises(SourceArchiveInvalid):
        extract_source(archive, tmp_path / "extracted")


def test_zip_build_entrypoint_keeps_execute_permission_without_privileged_mode(tmp_path):
    archive = tmp_path / "source.zip"
    with zipfile.ZipFile(archive, "w") as output:
        entry = zipfile.ZipInfo("build.sh")
        entry.external_attr = 0o104777 << 16
        output.writestr(entry, "#!/bin/sh\nexit 0\n")
    extract_source(archive, tmp_path / "source")
    assert (tmp_path / "source/build.sh").stat().st_mode & 0o7777 == 0o711
