"""Portable, local handoff manifest with file identity verification."""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections.abc import Mapping
from pathlib import Path, PurePosixPath

from .session import file_identity, publish_new_file


SCHEMA = "desktop-handoff-icd/v1"
_MAX_JSON = 1_048_576


def _file(root: Path, relative: str) -> Path:
    if not isinstance(relative, str) or any(c in relative for c in ("\\", ":", "\x00")):
        raise ValueError("Handoff paths must be portable relative paths")
    parts = relative.split("/")
    value = PurePosixPath(relative)
    if value.is_absolute() or any(part in ("", ".", "..") for part in parts):
        raise ValueError("Handoff path escapes the manifest directory")
    target = (root / Path(*value.parts)).resolve(strict=True)
    if not target.is_relative_to(root) or not target.is_file():
        raise ValueError("Handoff path does not resolve to a file inside the manifest directory")
    return target


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate handoff fields")
    return result


def validate_handoff(manifest: Path, *, root: Path | None = None) -> dict:
    """Read a v1 manifest and verify all sizes and digests without following escapes."""
    manifest = Path(manifest)
    directory = Path(root).resolve(strict=True) if root is not None else manifest.parent.resolve(strict=True)
    with manifest.open("rb") as stream:
        raw = stream.read(_MAX_JSON + 1)
    if len(raw) > _MAX_JSON:
        raise ValueError("Handoff manifest is too large")
    payload = json.loads(raw, object_pairs_hook=_unique_object)
    if (not isinstance(payload, dict) or set(payload) != {"schema", "operation", "artifacts"}
            or payload["schema"] != SCHEMA or not isinstance(payload["operation"], str)
            or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", payload["operation"])):
        raise ValueError("Invalid desktop handoff manifest")
    artifacts = payload["artifacts"]
    if not isinstance(artifacts, list) or not 1 <= len(artifacts) <= 100:
        raise ValueError("Invalid handoff artifact list")
    roles, paths = set(), set()
    for entry in artifacts:
        if (not isinstance(entry, dict) or set(entry) != {"role", "path", "size", "sha256"}
                or not isinstance(entry["role"], str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", entry["role"])
                or type(entry["size"]) is not int or entry["size"] < 0
                or not isinstance(entry["sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", entry["sha256"])):
            raise ValueError("Invalid handoff artifact")
        target = _file(directory, entry["path"])
        key = os.path.normcase(str(target))
        if entry["role"] in roles or key in paths or target == manifest.resolve():
            raise ValueError("Duplicate or recursive handoff artifact")
        roles.add(entry["role"])
        paths.add(key)
        identity = file_identity(target)
        if identity.size != entry["size"] or identity.sha256 != entry["sha256"]:
            raise ValueError("HANDOFF_ARTIFACT_CHANGED")
    return payload


def write_handoff(manifest: Path, *, operation: str, artifacts: Mapping[str, Path]) -> dict:
    """Publish a new optional manifest next to the artifact directory."""
    manifest = Path(manifest)
    root = manifest.parent.resolve(strict=True)
    entries = []
    for role, path in artifacts.items():
        target = Path(path).resolve(strict=True)
        if not target.is_relative_to(root):
            raise ValueError("Handoff artifacts must be inside the manifest directory")
        identity = file_identity(target)
        entries.append({"role": role, "path": target.relative_to(root).as_posix(),
                        "size": identity.size, "sha256": identity.sha256})
    payload = {"schema": SCHEMA, "operation": operation, "artifacts": entries}
    with tempfile.TemporaryDirectory(prefix=".acrobat-handoff-", dir=root) as workspace:
        temporary = Path(workspace) / manifest.name
        temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        evidence = validate_handoff(temporary, root=root)
        publish_new_file(temporary, manifest)
    return evidence
