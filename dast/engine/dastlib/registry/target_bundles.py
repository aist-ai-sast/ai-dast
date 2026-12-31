"""Validated target data revisions and atomic activation, independent of engine releases."""

from __future__ import annotations

import ctypes
import fcntl
import hashlib
import os
import shutil
import stat
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

import yaml
from pydantic import BaseModel, ConfigDict, Field

from dastlib import kernel
from dastlib.layout import SHARED_RUNBOOKS

MANIFEST_FILE = "bundle.json"
TARGET_FILE = "target.yaml"
SHARED_RUNBOOKS_DIRECTORY = ".engine-runbooks"
DEPENDENCIES_DIRECTORY = ".dependencies"
#: Bundle-only entries a materialized target leaves out: it reads shared runbooks and siblings live.
_SNAPSHOT_DIRECTORIES = (SHARED_RUNBOOKS_DIRECTORY, DEPENDENCIES_DIRECTORY)


class BundleInvalid(ValueError):
    """The revision cannot be trusted or is not valid target data."""


class ActivationConflict(ValueError):
    """Another publication changed the active revision since approval."""


class BundleManifest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target: str
    files: dict[str, str]
    dependencies: dict[str, str] = Field(default_factory=dict)

    @property
    def revision(self) -> str:
        # An older bundle without dependencies keeps its original content identity.
        payload = self.model_dump(exclude={"dependencies"} if not self.dependencies else set())
        return kernel.canonical_digest(payload).removeprefix("sha256:")

    def runbook_path(self, directory, reference):
        """Resolve a retained sibling-target reference inside this approved bundle."""
        dependency = _dependency_name(reference)
        if dependency in self.dependencies:
            relative = PurePosixPath(reference).parts[2:]
            candidate = Path(directory).joinpath(DEPENDENCIES_DIRECTORY, dependency, *relative)
        else:
            candidate = Path(directory) / reference
        try:
            name = candidate.resolve().relative_to(Path(directory).resolve()).as_posix()
        except ValueError as error:
            raise BundleInvalid(f"runbook reference escapes the approved bundle: {reference}") from error
        if name not in self.files:
            raise BundleInvalid(f"runbook document is missing from the approved bundle: {reference}")
        return str(candidate)


class BundleReference(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    directory: str
    target: str
    revision: str

    @property
    def shared_runbooks_directory(self) -> str:
        return os.path.join(self.directory, SHARED_RUNBOOKS_DIRECTORY)

    def relative_to(self, root: str | Path) -> BundleReference:
        """Persist a location relative to the instance's run root, independent of its host mount."""
        return self.model_copy(update={"directory": os.path.relpath(self.directory, root)})

    def resolved(self, root: str | Path) -> BundleReference:
        return self.model_copy(update={"directory": os.path.abspath(os.path.join(root, self.directory))})

    def verify(self) -> BundleManifest:
        manifest = read_bundle(self.directory, expected_revision=self.revision)
        if manifest.target != self.target:
            raise BundleInvalid("bundle belongs to a different target")
        return manifest


def _plain_name(value: str) -> str:
    if not value or value in {".", ".."} or Path(value).name != value or "\\" in value or "\x00" in value:
        raise BundleInvalid("target name must be one path component")
    if value.startswith("."):
        raise BundleInvalid("target name must not be hidden")
    return value


def _dependency_name(reference):
    parts = PurePosixPath(reference).parts
    if len(parts) >= 3 and parts[0] == "..":
        name = _plain_name(parts[1])
        if ".." in parts[2:]:
            raise BundleInvalid("dependency setup must remain inside its target directory")
        return name
    return ""


def dependency_runbook_targets(payload):
    """Existing depends_on setup references that need another target's files."""
    return tuple(dict.fromkeys(
        name for reference in _dependency_runbooks(payload) if (name := _dependency_name(reference))
    ))


def _dependency_runbooks(payload):
    return tuple(row["setup"] for row in payload.get("depends_on", ())
                 if isinstance(row, dict) and isinstance(row.get("setup"), str) and row["setup"].strip())


_RENAME_EXCHANGE = 2
_AT_FDCWD = -100


def _exchange(first: Path, second: Path) -> None:
    """Atomically swap two existing entries, so readers never see the target missing."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.renameat2(_AT_FDCWD, os.fsencode(first), _AT_FDCWD, os.fsencode(second), _RENAME_EXCHANGE) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(first))


def _sync(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def document_path(directory, reference, manifest=None) -> str:
    """Where a target in `directory` keeps the document it declares as `reference`, as its bundle retained it."""
    return os.path.realpath(
        manifest.runbook_path(directory, str(reference)) if manifest is not None
        else os.path.join(directory, str(reference)))


def reviewed_document_roots(bundle, *, project_root, targets_dir) -> tuple[str, str]:
    """Where the target's and the shared procedures of a run live: every document an agent is given comes from
    there, and only one from there is accepted back as a cleanup procedure."""
    roots = (
        (bundle.directory, bundle.shared_runbooks_directory) if bundle
        else (targets_dir, os.path.join(project_root, SHARED_RUNBOOKS))
    )
    return os.path.realpath(roots[0]), os.path.realpath(roots[1])


def target_files(directory: Path) -> dict[str, str]:
    """Each file of one target directory and its digest; the manifest is not one of its files."""
    files = {}
    for path in sorted(directory.rglob("*")):
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode) or not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
            raise BundleInvalid(f"bundle contains a non-regular entry: {path.relative_to(directory)}")
        if stat.S_ISREG(mode) and path != directory / MANIFEST_FILE:
            with path.open("rb") as stream:
                files[path.relative_to(directory).as_posix()] = hashlib.file_digest(stream, "sha256").hexdigest()
    if TARGET_FILE not in files:
        raise BundleInvalid(f"bundle has no {TARGET_FILE}")
    return files


#: What reading a target file can raise: the file, its encoding, or its YAML.
TARGET_FILE_ERRORS = (OSError, UnicodeDecodeError, yaml.YAMLError)


def read_target_payload(target_file: str | Path):
    """A target file's raw mapping, as written; raises one of `TARGET_FILE_ERRORS` when it cannot."""
    with open(target_file, encoding="utf-8") as spec_file:
        return yaml.safe_load(spec_file)


def read_bundle(directory: str | Path, *, expected_revision: str = "") -> BundleManifest:
    """Verify all files, including added files; a manifest alone is not evidence of integrity."""
    directory = Path(directory)
    try:
        manifest_path = directory / MANIFEST_FILE
        if manifest_path.is_symlink():
            raise BundleInvalid("bundle manifest must not be a symlink")
        manifest = BundleManifest.model_validate_json(manifest_path.read_bytes())
        _plain_name(manifest.target)
        if manifest.files != target_files(directory):
            raise BundleInvalid("target bundle content differs from its manifest")
        if expected_revision and manifest.revision != expected_revision:
            raise BundleInvalid("target bundle differs from the approved revision")
        return manifest
    except (OSError, ValueError) as error:
        raise BundleInvalid(str(error)) from error


def _materialized_files(manifest: BundleManifest) -> dict[str, str]:
    """The files a materialized revision holds: its own, without the manifest and bundle snapshots."""
    return {name: digest for name, digest in manifest.files.items()
            if PurePosixPath(name).parts[0] not in _SNAPSHOT_DIRECTORIES}


class TargetBundleStore:
    """One instance's target data. Only the active entry is mutable.

    `validate` is the engine's existing spec validator, including its instance policy and skills.
    Build and activation are separate so approval can name the exact content being activated.
    `materialize` activates a revision as an ordinary target directory instead of a link into the store.
    """

    def __init__(
        self,
        root: str | Path,
        *,
        validate: Callable[[dict], list[str]],
        active: str | Path | None = None,
        shared_runbooks: str | Path | None = None,
        materialize: bool = False,
    ):
        self.root = Path(root).absolute()
        self.active = Path(active).absolute() if active is not None else self.root / "active"
        self.revisions = self.root / "revisions"
        self.validate = validate
        self.shared_runbooks = Path(shared_runbooks) if shared_runbooks is not None else None
        self.materialize = materialize

    @contextmanager
    def _staged(self, source: Path) -> Iterator[Path]:
        """A private copy of one target directory, on the store's filesystem and under its group."""
        self.revisions.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".prepare-", dir=self.revisions) as temporary:
            staging = Path(temporary) / "bundle"
            # Preserve links so a source changed during copying is refused by the second inventory.
            shutil.copytree(source, staging, symlinks=True)
            # copytree copies private source modes, clearing inherited setgid. Restore it
            # before adding manifests or dependencies so they keep the store's shared group.
            staging.chmod(0o2700)
            yield staging

    def prepare(
        self, source: str | Path, *, dependencies: dict[str, Path] | None = None, payload: dict | None = None,
    ) -> BundleManifest:
        """Freeze `source` as a revision; `payload` replaces its target file in the frozen copy only."""
        source = Path(source)
        target_files(source)
        with self._staged(source) as staging:
            if payload is not None:
                (staging / TARGET_FILE).write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
            if self.shared_runbooks is not None:
                shared = staging / SHARED_RUNBOOKS_DIRECTORY
                if shared.exists():
                    raise BundleInvalid("shared runbooks are supplied by the engine")
                shutil.copytree(self.shared_runbooks, shared, symlinks=True)
            try:
                payload = read_target_payload(staging / TARGET_FILE)
            except TARGET_FILE_ERRORS as error:
                raise BundleInvalid(str(error)) from error
            if not isinstance(payload, dict):
                raise BundleInvalid(f"{TARGET_FILE} must contain a mapping")
            name = _plain_name(str(payload.get("name") or ""))
            problems = self.validate(payload)
            if problems:
                raise BundleInvalid("; ".join(problems))
            retained = self._retain_dependencies(staging, payload, dependencies or {})
            manifest = BundleManifest(target=name, files=target_files(staging), dependencies=retained)
            for reference in _dependency_runbooks(payload):
                manifest.runbook_path(staging, reference)
            self._keep(staging, manifest)
            return manifest

    def _keep(self, staging: Path, manifest: BundleManifest) -> None:
        """Store a staged directory as this manifest's revision; keeping it twice changes nothing."""
        kernel.atomic_jdump(str(staging / MANIFEST_FILE), manifest.model_dump())
        destination = self.revisions / manifest.target / manifest.revision
        destination.parent.mkdir(parents=True, exist_ok=True)
        # Serialize publishers of this target, not scans or research sessions.
        with open(destination.parent / ".publish.lock", "a+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if destination.exists():
                read_bundle(destination, expected_revision=manifest.revision)
            else:
                for path in sorted(staging.rglob("*"), reverse=True):
                    path.chmod(0o2750 if path.is_dir() else 0o640 | (path.stat().st_mode & 0o110))
                    _sync(path)
                staging.chmod(0o2750)
                _sync(staging)
                staging.rename(destination)
                _sync(destination.parent)
                _sync(self.revisions)

    @contextmanager
    def _existing(self, name: str) -> Iterator[Path]:
        """The active entry of `name`; what cannot be read there is the operator's to settle, not a draft's fault."""
        pointer = self.active / _plain_name(name)
        try:
            yield pointer
        except (OSError, BundleInvalid) as error:
            raise BundleInvalid(
                f"the existing target directory {pointer} cannot be read as a target, which only the operator "
                f"can settle: {error}"
            ) from error

    def active_revision(self, name: str, *, known: tuple[str, ...] = ()) -> str | None:
        """The revision `name` holds, None while the name is free, or "" for a directory that is none of `known`."""
        with self._existing(name) as pointer:
            return self._current_revision(pointer, tuple(self._revision_manifest(name, item) for item in known))

    def revision_payload(self, name: str, revision: str) -> dict:
        """The target file of one kept revision."""
        return read_target_payload(self.revisions / _plain_name(name) / revision / TARGET_FILE)

    def revision_files(self, name: str, revision: str) -> dict[str, str]:
        """The text of each file one kept revision publishes, without the engine's own snapshots."""
        directory = self.revisions / _plain_name(name) / revision
        files = _materialized_files(read_bundle(directory, expected_revision=revision))
        # A revision kept from a directory written by hand was never held to UTF-8.
        return {path: (directory / path).read_text(encoding="utf-8", errors="replace") for path in sorted(files)}

    def checkout(self, name: str, destination: Path, *, known: tuple[str, ...] = ()) -> str:
        """Write an editable copy of what `name` holds now, without the engine's own snapshots.

        A directory that is none of the `known` revisions is first kept as a revision, so replacing it is the same
        compare-and-swap as replacing a published bundle. It is not validated: it is what is being replaced.
        """
        revision = self.active_revision(name, known=known)
        if revision is None:
            raise BundleInvalid(f"there is no existing target {name!r}")
        if not revision:
            with self._existing(name) as pointer, self._staged(pointer) as staging:
                manifest = BundleManifest(target=name, files=target_files(staging))
                self._keep(staging, manifest)
            revision = manifest.revision
        self._copy_materialized(self.revisions / name / revision, destination)
        return revision

    @staticmethod
    def _retain_dependencies(staging, payload, authorized):
        """Freeze authorized setup trees, including their helpers and already-pinned dependencies."""
        destination = staging / DEPENDENCIES_DIRECTORY
        if destination.exists():
            raise BundleInvalid("dependency snapshots are supplied by the engine")
        retained = {}
        for name in dependency_runbook_targets(payload):
            if name not in authorized:
                raise BundleInvalid(f"dependency setup target {name!r} is not available for this publication")
            source = Path(authorized[name])
            original = target_files(source)
            manifest = read_bundle(source) if (source / MANIFEST_FILE).exists() else None
            copied = destination / name
            shutil.copytree(source, copied, symlinks=True)
            if target_files(copied) != original:
                raise BundleInvalid(f"dependency {name!r} changed while preparing its snapshot")
            if manifest is not None:
                read_bundle(copied, expected_revision=manifest.revision)
            retained[name] = manifest.revision if manifest else kernel.canonical_digest(original)
        return retained

    def _revision_manifest(self, name: str, revision: str | None) -> BundleManifest | None:
        return read_bundle(self.revisions / name / revision, expected_revision=revision) if revision else None

    def _current_revision(self, pointer: Path, candidates: tuple[BundleManifest | None, ...]) -> str | None:
        """The revision `pointer` holds; a materialized directory is matched by content to a candidate."""
        if not os.path.lexists(pointer):
            return None
        if os.path.lexists(pointer / MANIFEST_FILE):
            return read_bundle(pointer).revision
        try:
            present = target_files(pointer)
        except (OSError, BundleInvalid):
            present = None
        for candidate in candidates:
            if candidate is not None and present == _materialized_files(candidate):
                return candidate.revision
        return ""

    def holds(self, manifest: BundleManifest, *, expected_revision: str | None) -> bool:
        """Whether the active entry holds this revision or the one it replaces — what `activate` accepts."""
        name = _plain_name(manifest.target)
        replaced = self._revision_manifest(name, expected_revision)
        current = self._current_revision(self.active / name, (manifest, replaced))
        return current is not None and current in (manifest.revision, expected_revision)

    @staticmethod
    def _copy_materialized(revision: Path, destination: Path) -> None:
        """Copy a revision's own files into a new directory."""
        destination.mkdir()
        files = _materialized_files(read_bundle(revision))
        for name in sorted(files):
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(revision / name, target)
        if target_files(destination) != files:
            raise BundleInvalid("target bundle changed while it was copied")

    def _stage(self, destination: Path, staging: Path, pointer: Path) -> None:
        if not self.materialize:
            staging.symlink_to(os.path.relpath(destination, pointer.parent), target_is_directory=True)
            return
        self._copy_materialized(destination, staging)
        staging.chmod(0o2750)

    def activate(self, manifest: BundleManifest, *, expected_revision: str | None) -> Path:
        """Compare-and-swap the active revision. Repeating a completed publication is idempotent."""
        name = _plain_name(manifest.target)
        destination = self.revisions / name / manifest.revision
        read_bundle(destination, expected_revision=manifest.revision)
        self.active.mkdir(parents=True, exist_ok=True)
        with open(destination.parent / ".publish.lock", "a+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            pointer = self.active / name
            current = self._current_revision(pointer, (manifest, self._revision_manifest(name, expected_revision)))
            in_form = os.path.islink(pointer) != self.materialize
            if current == manifest.revision and in_form:
                return destination
            if current not in (manifest.revision, expected_revision):
                raise ActivationConflict("active target changed since this proposal was prepared")
            with tempfile.TemporaryDirectory(prefix=".activate-", dir=self.active) as temporary:
                pending = Path(temporary) / name
                self._stage(destination, pending, pointer)
                if os.path.lexists(pointer) and (self.materialize or not os.path.islink(pointer)):
                    # A directory cannot be renamed over; the old entry leaves with the temporary directory.
                    _exchange(pending, pointer)
                else:
                    os.replace(pending, pointer)
                _sync(self.active)
            return destination
