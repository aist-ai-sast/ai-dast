"""Text file sets accepted from research: portable names with no file/directory collisions."""

from pathlib import PurePosixPath
from typing import Annotated

from pydantic import AfterValidator


def _relative_path(name: str) -> str:
    path = PurePosixPath(name)
    if (
        not name
        or name == "."
        or path.is_absolute()
        or ".." in path.parts
        or str(path) != name
        or "\\" in name
        or "\x00" in name
    ):
        raise ValueError("files must have canonical relative paths")
    return name


RelativePath = Annotated[str, AfterValidator(_relative_path)]


def _relative_text_files(files: dict[str, str]) -> dict[str, str]:
    for name in files:
        path = PurePosixPath(_relative_path(name))
        if any(parent.as_posix() in files for parent in path.parents):
            raise ValueError("an entry cannot be both a file and directory")
    return files


RelativeTextFiles = Annotated[dict[str, str], AfterValidator(_relative_text_files)]


def _file_name(name: str) -> str:
    if not name or PurePosixPath(name).name != name or name in {".", ".."} or "\\" in name or "\x00" in name:
        raise ValueError("value must be a file name")
    return name


FileName = Annotated[str, AfterValidator(_file_name)]
