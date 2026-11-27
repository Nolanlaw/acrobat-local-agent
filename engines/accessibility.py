"""Inspect the existing tag tree and apply author-specified accessibility repairs."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import pikepdf as pk
from pydantic import BaseModel, ConfigDict, Field

from .preflight_router import PreflightError, PreflightRouter
from .redaction_structure import structure_consistent

MATTERHORN = "https://pdfa.org/resource/the-matterhorn-protocol/"
_LANGUAGE = re.compile(r"(?:[a-zA-Z]{2,8}|[ixIX])(?:-[A-Za-z0-9]{1,8})*")


class AccessibilityFix(BaseModel):
    model_config = ConfigDict(extra="forbid")
    language: str | None = None
    title: str | None = None
    display_document_title: bool | None = None
    marked: bool | None = None
    figure_alt: dict[str, str] = Field(default_factory=dict)
    heading_levels: dict[str, int] = Field(default_factory=dict)
    table_headers: dict[str, Literal["Row", "Column", "Both"]] = Field(default_factory=dict)


@dataclass
class Tag:
    key: str
    role: str
    obj: pk.Object
    table: str | None


def _tags(pdf):
    root = pdf.Root.get("/StructTreeRoot")
    tags, issues = {}, []
    if not isinstance(root, pk.Dictionary):
        return tags, issues
    role_map = root.get("/RoleMap", {})
    visited = set()

    def role_for(kind, key):
        ancestors = set()
        while kind in role_map:
            if kind in ancestors:
                issues.append({"code": "ROLE_MAP_CYCLE", "tag": key})
                break
            ancestors.add(kind)
            kind = str(role_map[kind])
        return kind.removeprefix("/")

    def walk(children, prefix, table, depth):
        if depth > 100:
            issues.append({"code": "STRUCTURE_DEPTH_EXCEEDED", "tag": prefix})
            return
        rows = children if isinstance(children, pk.Array) else [children]
        for index, obj in enumerate(rows, 1):
            if not isinstance(obj, pk.Dictionary) or "/S" not in obj:
                continue
            key = f"{prefix}.{index}" if prefix else str(index)
            if obj.is_indirect:
                if obj.objgen in visited:
                    issues.append({"code": "REPEATED_STRUCTURE_ELEMENT", "tag": key})
                    continue
                visited.add(obj.objgen)
            role = role_for(str(obj["/S"]), key)
            containing_table = key if role == "Table" else table
            tags[key] = Tag(key, role, obj, containing_table)
            walk(obj.get("/K"), key, containing_table, depth + 1)

    walk(root.get("/K"), "", None, 0)
    return tags, issues


def _xmp_title(pdf):
    if "/Metadata" not in pdf.Root:
        return ""
    try:
        with pdf.open_metadata(set_pikepdf_as_editor=False, update_docinfo=False, strict=True) as metadata:
            return str(metadata.get("dc:title") or "").strip()
    except (ValueError, TypeError, pk.PdfError):
        return ""


def structure_audit(pdf):
    tags, issues = _tags(pdf)
    checks = []

    def check(code, passed, *, checkpoint=None, tag=None):
        row = {"code": code, "passed": bool(passed)}
        if checkpoint:
            row["matterhorn_checkpoint"] = checkpoint
        if tag:
            row["tag"] = tag
        checks.append(row)
        if not passed:
            issues.append({key: value for key, value in row.items() if key != "passed"})

    root = pdf.Root.get("/StructTreeRoot")
    mark = pdf.Root.get("/MarkInfo", {})
    language = str(pdf.Root.get("/Lang", ""))
    title = _xmp_title(pdf)
    display = pdf.Root.get("/ViewerPreferences", {}).get("/DisplayDocTitle") is True
    check("STRUCTURE_TREE_MISSING_OR_EMPTY", bool(tags) and str(root.get("/Type")) == "/StructTreeRoot")
    if tags:
        try:
            consistent = structure_consistent(pdf)
        except (TypeError, ValueError, KeyError, pk.PdfError):
            consistent = False
        check("STRUCTURE_REFERENCES_INCONSISTENT", consistent)
    check("DOCUMENT_NOT_MARKED", mark.get("/Marked") is True)
    check("MARKINFO_SUSPECTS_TRUE", mark.get("/Suspects") is not True, checkpoint="01-007")
    check("DOCUMENT_LANGUAGE_MISSING_OR_INVALID", bool(_LANGUAGE.fullmatch(language)), checkpoint="11")
    check("XMP_TITLE_MISSING", bool(title), checkpoint="06")
    check("DISPLAY_DOCUMENT_TITLE_DISABLED", display, checkpoint="07")
    previous = 0
    tables = {tag.table for tag in tags.values() if tag.role == "TH"}
    figures, headings = [], []
    for tag in tags.values():
        if tag.role == "Figure":
            has_alt = bool(str(tag.obj.get("/Alt", "")).strip())
            has_replacement = bool(str(tag.obj.get("/ActualText", "")).strip())
            check("FIGURE_ALT_MISSING", has_alt, checkpoint="13", tag=tag.key)
            check("FIGURE_ALTERNATIVE_OR_REPLACEMENT_MISSING", has_alt or has_replacement,
                  checkpoint="13-004", tag=tag.key)
            figures.append({"tag": tag.key, "has_alt": has_alt})
        if re.fullmatch(r"H[1-9]\d*", tag.role):
            level = int(tag.role[1:])
            check("HEADING_LEVEL_SKIPPED", level <= previous + 1, checkpoint="14", tag=tag.key)
            headings.append({"tag": tag.key, "level": level})
            previous = level
        if tag.role == "Table":
            check("TABLE_HEADER_MISSING", tag.key in tables, checkpoint="15", tag=tag.key)
    return {"structure_tree_present": isinstance(root, pk.Dictionary), "tag_count": len(tags), "language": language,
            "marked": mark.get("/Marked") is True, "title": title, "display_document_title": display,
            "figures": figures, "headings": headings, "machine_checks": checks, "issues": issues}


def matterhorn_checklist():
    return {"protocol": "Matterhorn 1.1 (PDF/UA-1)", "source": MATTERHORN, "manual_checks": [
        {"checkpoint": "01", "method": "screen_reader", "status": "pending",
         "review": "Read representative pages in sequence. Confirm the reading order, meaningful tags, and artifact treatment."},
        {"checkpoint": "04", "method": "visual_and_screen_reader", "status": "pending",
         "review": "Check that color and layout cues have equivalent meaning in the text or tags."},
        {"checkpoint": "08", "method": "compare_to_page", "status": "pending",
         "review": "Compare OCR text with sample scanned passages, including numbers and punctuation."},
        {"checkpoint": "11-007", "method": "screen_reader", "status": "pending",
         "review": "Listen for correct pronunciation after language changes."},
        {"checkpoint": "13", "method": "screen_reader", "status": "pending",
         "review": "Compare the description of each sampled figure with the information it conveys."},
        {"checkpoint": "14", "method": "headings_navigation", "status": "pending",
         "review": "Navigate by headings and compare the hierarchy with the visible sections."},
        {"checkpoint": "15", "method": "table_navigation", "status": "pending",
         "review": "Move across cells and confirm the announced row and column headers, including spans."},
        {"checkpoint": "27", "method": "keyboard", "status": "pending",
         "review": "Follow key bookmarks and links to their intended targets."},
        {"checkpoint": "28", "method": "keyboard_and_screen_reader", "status": "pending",
         "review": "Tab through annotations and fields. Check the focus order, labels, states, and error messages."},
    ]}


def audit_accessibility(source: Path, *, router=None, standard="PDF/UA-1", password=None):
    with pk.Pdf.open(source, password=password or "", attempt_recovery=False) as pdf:
        evidence = structure_audit(pdf)
    try:
        result = (router if router is not None else PreflightRouter()).check_only(source, standard)
    except PreflightError as error:
        result = {"code": error.code, "message": str(error), "compliant": None}
    return {**evidence, "standard": standard, "validator": result, "matterhorn": matterhorn_checklist()}


def fix_accessibility(pdf, fix: AccessibilityFix):
    before = structure_audit(pdf)
    tags, _ = _tags(pdf)
    changed = []
    if fix.language is not None:
        if not _LANGUAGE.fullmatch(fix.language):
            raise ValueError("INVALID_DOCUMENT_LANGUAGE")
        pdf.Root["/Lang"] = pk.String(fix.language)
        changed.append("language")
    if fix.title is not None:
        if not fix.title.strip():
            raise ValueError("DOCUMENT_TITLE_REQUIRED")
        with pdf.open_metadata(set_pikepdf_as_editor=False, update_docinfo=True) as metadata:
            metadata["dc:title"] = fix.title
        changed.append("title")
    if fix.display_document_title is not None:
        preferences = pdf.Root.get("/ViewerPreferences", pk.Dictionary())
        preferences["/DisplayDocTitle"] = fix.display_document_title
        pdf.Root["/ViewerPreferences"] = preferences
        changed.append("display_document_title")
    if fix.marked is not None:
        if fix.marked and not tags:
            raise ValueError("MARKED_REQUIRES_EXISTING_TAG_TREE")
        mark = pdf.Root.get("/MarkInfo", pk.Dictionary())
        mark["/Marked"] = fix.marked
        pdf.Root["/MarkInfo"] = mark
        changed.append("marked")
    for key, value in fix.figure_alt.items():
        if key not in tags or tags[key].role != "Figure" or not value.strip():
            raise ValueError("FIGURE_ALT_REQUIRES_TAG_AND_TEXT")
        tags[key].obj["/Alt"] = pk.String(value)
        changed.append(f"figure_alt:{key}")
    for key, level in fix.heading_levels.items():
        if key not in tags or not re.fullmatch(r"H\d*", tags[key].role) or not 1 <= level <= 6:
            raise ValueError("HEADING_REPAIR_REQUIRES_EXISTING_HEADING_AND_LEVEL")
        tags[key].obj["/S"] = pk.Name(f"/H{level}")
        changed.append(f"heading_level:{key}")
    for key, scope in fix.table_headers.items():
        if key not in tags or tags[key].role not in ("TD", "TH") or tags[key].table is None:
            raise ValueError("TABLE_HEADER_REQUIRES_EXISTING_TABLE_CELL")
        tag = tags[key].obj
        tag["/S"] = pk.Name.TH
        old = tag.get("/A")
        attrs = list(old) if isinstance(old, pk.Array) else [old] if old is not None else []
        for entry in attrs:
            if isinstance(entry, pk.Dictionary) and str(entry.get("/O")) == "/Table":
                entry["/Scope"] = pk.Name("/" + scope)
                break
        else:
            attrs.append(pk.Dictionary(O=pk.Name.Table, Scope=pk.Name("/" + scope)))
        tag["/A"] = attrs[0] if len(attrs) == 1 else pk.Array(attrs)
        changed.append(f"table_header:{key}")
    return {"repairs": changed, "before_issues": before["issues"], "after": structure_audit(pdf)}
