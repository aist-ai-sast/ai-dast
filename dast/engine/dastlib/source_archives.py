"""Source archive extraction shared by uploaded resources and pinned repository exports."""

import errno
import hashlib
import lzma
import os
import shutil
import stat
import tarfile
import tempfile
import zipfile
import zlib
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from pydantic import BaseModel, ConfigDict, Field

from dastlib import layout

#: What the format parsers raise for content they cannot read. `RuntimeError` is an encrypted or unsupported ZIP.
_UNREADABLE = (tarfile.TarError, zipfile.BadZipFile, zlib.error, lzma.LZMAError, EOFError, RuntimeError,
               UnicodeDecodeError)
#: System errors that only the archive's own entry names cause: a file where a directory is needed, a name too long.
_IMPOSSIBLE_NAMES = {errno.EEXIST, errno.ENOTDIR, errno.EISDIR, errno.ENAMETOOLONG}


class SourceArchiveInvalid(ValueError):
    """The content is not a ZIP or TAR that can be extracted safely."""


class SourceArchive(BaseModel):
    """An uploaded snapshot's identity, independent of a Git revision or intake task."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    provenance: str = ""


def archive_path(project_root: str, archive: SourceArchive) -> Path:
    return Path(layout.target_repo_dir(project_root, {}, ".archives")) / archive.sha256


def retain_source_archive(project_root: str, source: BinaryIO, archive: SourceArchive) -> None:
    """Retain verified bytes in the existing source root, outside transient onboarding intake."""
    destination = archive_path(project_root, archive)
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(dir=destination.parent) as temporary:
        staged = Path(temporary) / "archive"
        with staged.open("w+b") as output:
            os.fchmod(output.fileno(), 0o600)
            shutil.copyfileobj(source, output)
            output.flush()
            output.seek(0)
            _verify(output, archive)
            extract_source(output, Path(temporary) / "tree")
            os.fsync(output.fileno())
        os.replace(staged, destination)


def materialize_source_archive(project_root: str, archive: SourceArchive, destination: Path) -> None:
    """Give a consumer a fresh tree of the approved bytes, never an agent-modified cache."""
    descriptor = os.open(archive_path(project_root, archive), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("source archive must be a regular file")
        _verify(source, archive)
        extract_source(source, destination)


def _verify(source: BinaryIO, archive: SourceArchive) -> None:
    if hashlib.file_digest(source, "sha256").hexdigest() != archive.sha256:
        raise ValueError("source archive checksum changed")
    source.seek(0)


def extract_source(archive, destination: Path) -> None:
    """Extract with the format's parser, preserving safe build-script permissions.

    Content that cannot be extracted raises `SourceArchiveInvalid`; a failure of the host stays an `OSError`.
    """
    try:
        _extract(archive, destination)
    except _UNREADABLE as error:
        raise SourceArchiveInvalid(f"the file cannot be extracted as a ZIP or TAR archive: {error}") from error
    except OSError as error:
        # The gzip and bzip2 readers report damaged content as an `OSError` without a system error number.
        if error.errno is not None and error.errno not in _IMPOSSIBLE_NAMES:
            raise
        reason = error.strerror or error
        raise SourceArchiveInvalid(f"the archive is damaged: {reason}") from error


def _extract(archive, destination: Path) -> None:
    destination.mkdir(mode=0o700, exist_ok=True)
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as source:
            for entry in source.infolist():
                name = PurePosixPath(entry.filename)
                if (
                    name.is_absolute()
                    or ".." in name.parts
                    or "\\" in entry.filename
                    or ((entry.external_attr >> 16) & 0o170000) == 0o120000
                ):
                    raise SourceArchiveInvalid("source archive contains an unsafe path or symbolic link")
                extracted = Path(source.extract(entry, destination))
                if not entry.is_dir():
                    extracted.chmod(0o600 | ((entry.external_attr >> 16) & 0o111))
    else:
        if hasattr(archive, "seek"):
            archive.seek(0)
        with (tarfile.open(fileobj=archive) if hasattr(archive, "read") else tarfile.open(archive)) as source:
            source.extractall(destination, filter="data")
    for path in destination.rglob("*"):
        mode = path.lstat().st_mode
        if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode) or stat.S_ISLNK(mode)):
            raise SourceArchiveInvalid("source archive contains an unreadable entry")
