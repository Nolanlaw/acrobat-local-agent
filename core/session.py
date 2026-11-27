"""A private same-volume workspace with one staged PDF per session."""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path


class VersionConflict(RuntimeError):
    """The source or its open Acrobat document changed during the session."""


@dataclass(frozen=True)
class FileIdentity:
    sha256: str
    device: int
    inode: int
    size: int
    mtime_ns: int


def file_identity(path: Path) -> FileIdentity:
    def stamp(stat):
        return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns

    with path.open("rb") as stream:
        before = stamp(os.fstat(stream.fileno()))
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if before != stamp(os.fstat(stream.fileno())) or before != stamp(path.stat()):
            raise VersionConflict(f"File changed while it was being read: {path}")
    return FileIdentity(digest, *before)


@dataclass(frozen=True)
class HostVersion:
    generation: int | str
    dirty: bool


@dataclass(frozen=True)
class DocumentVersion:
    disk: FileIdentity
    host: HostVersion | None


def publish_new_file(staged: Path, output: Path) -> None:
    """Publish a closed candidate atomically and fail if the output exists."""
    if os.name == "nt":
        staged.rename(output)
    else:
        # POSIX rename can replace an existing destination. The session's
        # staging directory is on the destination volume and is cleaned up separately.
        os.link(staged, output)


class DocumentSession:
    """Apply steps to ``staged_path`` and call commit with a readback verifier.

    ``host_version`` observes the *source* Acrobat document if there is one.
    Offline clients can omit it. The caller closes all staged handles before commit.
    """

    def __init__(self, source: Path, output: Path, *, host_version: Callable[[], HostVersion] | None = None):
        self.source = Path(source).resolve(strict=True)
        output = Path(output)
        self.output = output.parent.resolve(strict=True) / output.name
        self._read_host = host_version
        self._workspace: tempfile.TemporaryDirectory | None = None
        self._committed = False

    def _version(self) -> DocumentVersion:
        host = self._read_host() if self._read_host is not None else None
        return DocumentVersion(file_identity(self.source), host)

    def __enter__(self) -> DocumentSession:
        if self._workspace is not None or self._committed:
            raise RuntimeError("Document session is already active or committed")
        if self.output.exists() or self.output.is_symlink():
            raise FileExistsError(self.output)
        self.version = self._version()
        if self.version.host is not None and self.version.host.dirty:
            raise VersionConflict("Save the source Acrobat document before staging it")
        self._workspace = tempfile.TemporaryDirectory(prefix=".acrobat-session-", dir=self.output.parent)
        self.staged_path = Path(self._workspace.name) / self.output.name
        try:
            shutil.copyfile(self.source, self.staged_path)
            if file_identity(self.staged_path).sha256 != self.version.disk.sha256 or self._version() != self.version:
                raise VersionConflict("Source changed while the working copy was staged")
        except BaseException:
            self.abort()
            raise
        return self

    def commit(self, verify: Callable[[Path], bool | None]) -> Path:
        if self._workspace is None or self._committed:
            raise RuntimeError("Document session is not open for commit")
        if self._version() != self.version:
            raise VersionConflict("Source version changed before verification")
        before = file_identity(self.staged_path)
        if verify(self.staged_path) is False:
            raise ValueError("Staged PDF failed verification")
        if self._version() != self.version or file_identity(self.staged_path) != before:
            raise VersionConflict("Source or staged PDF changed during verification")
        publish_new_file(self.staged_path, self.output)
        self._committed = True
        return self.output

    def abort(self) -> None:
        if self._workspace is not None:
            self._workspace.cleanup()
            self._workspace = None

    def __exit__(self, *_exc) -> None:
        self.abort()
