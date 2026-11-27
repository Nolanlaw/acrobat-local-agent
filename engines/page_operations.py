"""Select page objects in place while maintaining local PDF navigation."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pikepdf as pk
from mcp.server.mcpserver.exceptions import ToolError
from pypdf import PdfReader

from core.session import publish_new_file
from .redaction_structure import prune_structure


def assemble_with_page_labels(sources, output):
    """Preserve logical labels on the selected-page bookmark assembly route."""
    from desktop_pdf import assemble_with_bookmarks

    labels, has_labels = [], False
    for source, selection in sources:
        reader = PdfReader(source)
        if reader.is_encrypted:
            raise ToolError("Unlock the source PDF before assembling: " + source.name)
        total = len(reader.pages)
        pages = range(1, total + 1) if selection is None else selection
        if not pages or any(not 1 <= page <= total for page in pages):
            raise ToolError(f"{source.name}: choose one or more pages in 1..{total}")
        if "/PageLabels" in reader.root_object:
            has_labels = True
            source_labels = reader.page_labels
            labels.extend(source_labels[number - 1] for number in pages)
        else:
            labels.extend(str(number) for number in range(len(labels) + 1, len(labels) + len(pages) + 1))
    if not has_labels:
        return assemble_with_bookmarks(sources, output)

    with tempfile.TemporaryDirectory(prefix=".pdf-labels-", dir=output.parent) as directory:
        intermediate = Path(directory) / "assembled.pdf"
        candidate = Path(directory) / "labeled.pdf"
        result = assemble_with_bookmarks(sources, intermediate)
        with pk.Pdf.open(intermediate, attempt_recovery=False) as pdf:
            labels_tree = pk.NumberTree.new(pdf)
            for index, label in enumerate(labels):
                labels_tree[index] = pk.Dictionary(P=pk.String(label))
            pdf.Root.PageLabels = labels_tree.obj
            pdf.save(candidate, fix_metadata_version=False)
        if PdfReader(candidate).page_labels != labels:
            raise ToolError("Saved PDF logical labels differ from the requested selection")
        publish_new_file(candidate, output)
    return {**result, "file_path": str(output)}


def _local_action(action):
    return isinstance(action, pk.Dictionary) and str(action.get("/S")) == "/GoTo"


def _array_destination(value):
    return value.get("/D") if isinstance(value, pk.Dictionary) else value


def _remap_labels(pdf, indices):
    if "/PageLabels" not in pdf.Root:
        return
    old = pk.NumberTree(pdf.Root["/PageLabels"])
    rules = sorted(old.keys())
    tree = pk.NumberTree.new(pdf)
    for position, index in enumerate(indices):
        matches = [rule for rule in rules if rule <= index]
        if not matches:
            label = pk.Dictionary(S=pk.Name.D, St=index + 1)
        else:
            start = matches[-1]
            label = pk.Dictionary(old[start])
            if "/S" in label:
                label["/St"] = int(label.get("/St", 1)) + index - start
        tree[position] = label
    pdf.Root["/PageLabels"] = tree.obj


def _prune_form_widgets(pdf):
    form = pdf.Root.get("/AcroForm")
    if form is None:
        return
    widgets = {annot.objgen for page in pdf.pages for annot in page.obj.get("/Annots", [])
               if str(annot.get("/Subtype")) == "/Widget"}
    removed, visited = set(), set()

    def keep(field, depth):
        if depth > 64 or (field.is_indirect and field.objgen in visited):
            raise ValueError("INVALID_ACROFORM_FIELD_TREE")
        if field.is_indirect:
            visited.add(field.objgen)
        if str(field.get("/Subtype")) == "/Widget" and field.objgen not in widgets:
            removed.add(field.objgen)
            return False
        kids = field.get("/Kids")
        if kids:
            retained = [kid for kid in kids if keep(kid, depth + 1)]
            if not retained:
                removed.add(field.objgen)
                return False
            if "/Opt" in field and int(field.get("/Ff", 0)) & (1 << 15) and len(field["/Opt"]) == len(kids):
                indices = {kid.objgen for kid in retained}
                field["/Opt"] = pk.Array(value for value, kid in zip(field["/Opt"], kids) if kid.objgen in indices)
            if str(field.get("/FT")) == "/Btn" and int(field.get("/Ff", 0)) & (1 << 15):
                value = str(field.get("/V", "/Off"))
                if value != "/Off" and all(str(kid.get("/AS")) != value for kid in retained):
                    field["/V"] = pk.Name.Off
            field["/Kids"] = pk.Array(retained)
        return True

    form["/Fields"] = pk.Array(field for field in form.get("/Fields", []) if keep(field, 0))
    if "/CO" in form:
        form["/CO"] = pk.Array(field for field in form["/CO"] if field.objgen not in removed)


def order_pages(pdf, numbers, *, extract):
    pages = list(pdf.pages)
    indices = [number - 1 for number in numbers]
    if (not indices or len(set(indices)) != len(indices) or not all(0 <= index < len(pages) for index in indices)
            or not extract and len(indices) != len(pages)):
        raise ValueError("INVALID_PAGE_SELECTION_OR_PERMUTATION")
    keep = {pages[index].objgen for index in indices}
    original = {page.objgen for page in pages}
    removed_names, named = [], {}
    trees = pdf.Root.get("/Names", {})
    name_tree = pk.NameTree(trees["/Dests"]) if "/Dests" in trees else None
    old_dests = pdf.Root.get("/Dests", {})
    if name_tree is not None:
        named.update(name_tree.items())
    named.update({key.removeprefix("/"): value for key, value in old_dests.items()})

    def target(value):
        value = _array_destination(value)
        if isinstance(value, (pk.String, pk.Name)):
            value = _array_destination(named.get(str(value).removeprefix("/")))
        if not isinstance(value, pk.Array) or not value or not isinstance(value[0], pk.Dictionary):
            return None
        return value[0].objgen

    def dropped(value):
        identity = target(value)
        return identity in original and identity not in keep

    _remap_labels(pdf, indices)
    if "/Outlines" in pdf.Root:
        with pdf.open_outline(max_depth=100, strict=True) as outline:
            def maintain(items):
                result = []
                for item in items:
                    item.children = maintain(item.children)
                    destination = item.action.get("/D") if _local_action(item.action) else item.destination
                    if not dropped(destination):
                        result.append(item)
                    elif item.children:
                        item.destination = item.action = None
                        for key in ("/Dest", "/A"):
                            if key in item.obj:
                                del item.obj[key]
                        result.append(item)
                return result

            outline.root = maintain(outline.root)
    for index in indices:
        page = pages[index]
        if "/Annots" in page.obj:
            retained = []
            for annot in page.obj["/Annots"]:
                action = annot.get("/A")
                destination = action.get("/D") if _local_action(action) else annot.get("/Dest")
                if str(annot.get("/Subtype")) != "/Link" or not dropped(destination):
                    retained.append(annot)
            page.obj["/Annots"] = pk.Array(retained)
    if name_tree is not None:
        for name, value in list(name_tree.items()):
            if dropped(value):
                del name_tree[name]
                removed_names.append(name)
    for name, value in list(old_dests.items()):
        if dropped(value):
            del old_dests[name]
            removed_names.append(name.removeprefix("/"))
    if dropped(pdf.Root.get("/OpenAction")) or (_local_action(pdf.Root.get("/OpenAction"))
            and dropped(pdf.Root["/OpenAction"].get("/D"))):
        del pdf.Root["/OpenAction"]
    del pdf.pages[:]
    for index in indices:
        pdf.pages.append(pages[index])
    if [page.objgen for page in pdf.pages] != [pages[index].objgen for index in indices]:
        raise ValueError("PAGE_IDENTITY_NOT_PRESERVED")
    if keep != original:
        _prune_form_widgets(pdf)
        if "/StructTreeRoot" in pdf.Root:
            prune_structure(pdf)
    return {"source_pages": numbers, "dropped_named_destinations": sorted(set(removed_names))}
