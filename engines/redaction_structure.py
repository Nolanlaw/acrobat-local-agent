"""Rebuild tagged-PDF references from the content that survived a rewrite."""

from __future__ import annotations

from collections import defaultdict

import pikepdf as pk

from .redaction_sanitize import dictionaries


def _items(value):
    return list(value) if isinstance(value, pk.Array) else [] if value is None else [value]


def _drop(owner, *keys):
    for key in keys:
        if key in owner:
            del owner[key]


def _marked_ids(content, resources):
    properties = (resources if resources is not None else {}).get("/Properties", {})
    stack = []
    ids = set()
    for item in pk.parse_content_stream(content):
        op = str(item.operator)
        if op in ("BDC", "BMC"):
            value = item.operands[1] if op == "BDC" else None
            if isinstance(value, pk.Name):
                value = properties.get(str(value))
            number = value.get("/MCID") if isinstance(value, pk.Dictionary) else None
            stack.append(number if type(number) is int and number >= 0 else None)
        elif op == "EMC" and stack:
            stack.pop()
        elif op in ("Do", "INLINE IMAGE", "S", "s", "f", "F", "f*", "B", "B*", "b", "b*", "sh") or (
            op in ("Tj", "TJ", "'", '"') and any(isinstance(value, pk.String) and bytes(value)
                                               for value in _items(item.operands[-1]))
        ):
            ids.update(number for number in stack if number is not None)
    return ids


class _Links:
    """Resolve the page, form-stream or annotation behind a structure leaf."""

    def __init__(self, pdf):
        self.content = {}
        self.annotations = {}
        seen = set()
        for page in pdf.pages:
            for annot in page.obj.get("/Annots", []):
                if annot.is_indirect:
                    self.annotations[annot.objgen] = (page.obj.objgen, annot)
            for scope in page.content_scopes(kinds=("page", "form")):
                owner = page.obj if scope.kind == "page" else scope.content
                if scope.kind == "page" or owner.objgen not in seen:
                    data = page if scope.kind == "page" else scope.content
                    self.content[owner.objgen] = (owner, _marked_ids(data, scope.resources))
                    seen.add(owner.objgen)

    def target(self, item, page):
        if not isinstance(page, pk.Dictionary) or not page.is_indirect:
            return None
        owner = page
        if isinstance(item, pk.Dictionary):
            if str(item.get("/Type")) == "/OBJR":
                annotation = item.get("/Obj")
                if not isinstance(annotation, pk.Dictionary) or not annotation.is_indirect:
                    return None
                row = self.annotations.get(annotation.objgen)
                return (annotation, None) if row is not None and row[0] == page.objgen else None
            owner = item.get("/Stm", page)
            item = item.get("/MCID")
        if type(item) is int and isinstance(owner, (pk.Dictionary, pk.Stream)) and owner.is_indirect:
            row = self.content.get(owner.objgen)
            if row is not None and item in row[1]:
                return owner, item
        return None


def _element(item):
    return isinstance(item, pk.Dictionary) and item.is_indirect and "/S" in item


def prune_structure(pdf):
    """Keep valid structure leaves, discard stale parent entries, and reindex survivors."""
    root = pdf.Root.get("/StructTreeRoot")
    if root is None:
        for page in pdf.pages:
            _drop(page.obj, "/StructParents")
        return
    links = _Links(pdf)
    for owner, _ in links.content.values():
        _drop(owner, "/StructParents")
    for _, annot in links.annotations.values():
        _drop(annot, "/StructParent")
    entries = defaultdict(dict)
    owners = {}
    seen = set()

    def retain(item, parent, page, depth):
        if not _element(item) or item.objgen in seen or depth >= 64:
            return False
        seen.add(item.objgen)
        page = item.get("/Pg", page)
        kept = []
        for child in _items(item.get("/K")):
            if _element(child):
                if retain(child, item, page, depth + 1):
                    kept.append(child)
                continue
            resolved = links.target(child, child.get("/Pg", page) if isinstance(child, pk.Dictionary) else page)
            if resolved is not None:
                owner, index = resolved
                if index in entries[owner.objgen]:
                    continue
                entries[owner.objgen][index] = item
                owners[owner.objgen] = owner
                kept.append(child)
        if kept:
            item["/K"] = pk.Array(kept)
            item["/P"] = parent
            _drop(item, "/Alt", "/ActualText", "/E")
        return bool(kept)

    kept = [item for item in _items(root.get("/K")) if retain(item, root, None, 0)]
    if not kept:
        _drop(pdf.Root, "/StructTreeRoot", "/MarkInfo")
        return
    root["/K"] = pk.Array(kept)
    _drop(root, "/IDTree")
    numbers = []
    for parent_key, (objgen, mapping) in enumerate(entries.items()):
        owner = owners[objgen]
        if None in mapping:
            owner["/StructParent"] = parent_key
            parent_value = mapping[None]
        else:
            owner["/StructParents"] = parent_key
            parent_value = pk.Array(mapping.get(index) for index in range(max(mapping) + 1))
        numbers.extend([parent_key, parent_value])
    root["/ParentTree"] = pk.Dictionary(Nums=pk.Array(numbers))
    root["/ParentTreeNextKey"] = len(entries)


def structure_consistent(pdf):
    """Check direct and reverse references on the independently reopened PDF."""
    root = pdf.Root.get("/StructTreeRoot")
    elements = {obj.objgen for obj in dictionaries(pdf) if str(obj.get("/Type")) == "/StructElem"}
    if root is None:
        return not elements
    links = _Links(pdf)
    parent_tree = root.get("/ParentTree", {})
    values = parent_tree.get("/Nums", [])
    if len(values) % 2:
        return False
    entries = dict(zip(list(values)[::2], list(values)[1::2]))
    seen = set()
    checked = set()

    def check(item, parent, page, depth):
        if (not _element(item) or item.objgen in seen or depth >= 64 or "/P" not in item
                or item["/P"].objgen != parent.objgen):
            return False
        seen.add(item.objgen)
        page = item.get("/Pg", page)
        children = _items(item.get("/K"))
        for child in children:
            if _element(child):
                if not check(child, item, page, depth + 1):
                    return False
                continue
            target = links.target(child, child.get("/Pg", page) if isinstance(child, pk.Dictionary) else page)
            if target is None:
                return False
            owner, index = target
            parent_key = owner.get("/StructParent" if index is None else "/StructParents")
            reverse = entries.get(parent_key)
            if index is not None:
                reverse = reverse[index] if isinstance(reverse, pk.Array) and index < len(reverse) else None
            if not isinstance(reverse, pk.Dictionary) or reverse.objgen != item.objgen:
                return False
            checked.add((parent_key, index))
        return bool(children)

    root_children = _items(root.get("/K"))
    expected = {(key, index) for key, value in entries.items()
                for index in (range(len(value)) if isinstance(value, pk.Array) else (None,))
                if index is None or value[index] is not None}
    return (bool(root_children) and all(check(item, root, None, 0) for item in root_children)
            and checked == expected and elements <= seen)
