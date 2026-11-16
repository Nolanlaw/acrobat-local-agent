"""Parse Acrobat .sequ workflows and stage local copies for native playback."""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from mcp.server.mcpserver.exceptions import ToolError


NS = "{http://ns.adobe.com/acrobat/workflow/2012}"
METADATA_KEYS = {"Title": "title", "Author": "author", "Subject": "subject", "Keywords": "keywords"}
SAVE_TYPES = {"WorkflowPlaybackSave", "WorkflowPlaybackSaveAs"}


@dataclass
class Workflow:
    path: Path
    raw: bytes
    root: ET.Element

    @property
    def title(self) -> str:
        return self.root.get("title", "")

    @property
    def commands(self) -> list[ET.Element]:
        return list(self.root.iter(NS + "Command"))

    def inspect(self) -> dict:
        steps = []
        for element in self.root.iter():
            if element.tag == NS + "Instruction":
                steps.append({"kind": "instruction", "label": element.get("label"),
                              "pause_before": element.get("pauseBefore") == "true"})
            elif element.tag == NS + "Command":
                name = element.get("name", "")
                options = [node.get("name", "") for node in element.iter(NS + "Item")]
                script = "script" in name.lower() or any("script" in key.lower() for key in options)
                steps.append({"kind": "command", "name": name, "prompt_user": element.get("promptUser") == "true",
                              "pause_before": element.get("pauseBefore") == "true", "settings": options,
                              "may_execute_script": script})
        try:
            self.local_metadata()
        except ToolError as error:
            local_error = str(error)
        else:
            local_error = None
        return {"file_path": str(self.path), "sha256": hashlib.sha256(self.raw).hexdigest(),
                "title": self.title, "description": self.root.get("description", ""), "steps": steps,
                "local_execution": local_error is None, "native_only_reason": local_error}

    def local_metadata(self) -> dict[str, str]:
        # Treat embedded filenames, unknown commands, prompts, XML nodes and
        # save destinations as native-only rather than guessing their behavior.
        groups = list(self.root)
        if not groups or any(group.tag != NS + "Group" for group in groups):
            raise ToolError("This workflow has native input directives or unsupported groups")
        steps = [step for group in groups for step in group]
        if any(step.tag not in {NS + "Command", NS + "Instruction"} or
               step.get("pauseBefore", "false") != "false" or step.get("promptUser", "false") != "false"
               for step in steps):
            raise ToolError("The workflow requires Acrobat prompts or has unsupported directives")
        commands = self.commands
        if len(commands) < 2 or commands[-1].get("name") != "WorkflowPlaybackSaveFiles":
            raise ToolError("Local execution requires metadata commands followed by one Save step")
        changes = {}
        for command in commands:
            name = command.get("name")
            children = list(command)
            if len(children) != 1 or children[0].tag != NS + "Items":
                raise ToolError(f"Unrecognized options for {name}")
            options = list(children[0])
            if name == "WorkflowPlaybackSaveFiles" and command is commands[-1]:
                if (len(options) != 1 or options[0].tag != NS + "Item" or
                        options[0].get("name") != "DocSaveDestType" or options[0].get("type") != "string" or
                        options[0].get("value") not in SAVE_TYPES or len(options[0])):
                    raise ToolError("The Save options need the native Acrobat wizard")
                continue
            if name != "GeneralInfo":
                raise ToolError(f"The native Acrobat wizard is required for command {name!r}")
            fields, leave = {}, {}
            for option in options:
                key = option.get("name")
                if option.tag == NS + "Items" and key == "LeaveAsIs":
                    for field in option:
                        k = field.get("name")
                        if (field.tag != NS + "Item" or k not in METADATA_KEYS or
                                field.get("type") != "boolean" or field.get("value") not in {"true", "false"}):
                            raise ToolError("Invalid GeneralInfo LeaveAsIs option")
                        leave[k] = field.get("value") == "true"
                elif option.tag == NS + "Item" and key in METADATA_KEYS and option.get("type") in {"text", "null"}:
                    fields[key] = option.get("value", "")
                else:
                    raise ToolError("Unrecognized GeneralInfo metadata option")
            changes.update({key: value for key, value in fields.items() if not leave.get(key, False)})
        if not changes:
            raise ToolError("The workflow contains no explicit metadata changes")
        return changes


def read_action(value: str) -> Workflow:
    path = Path(value)
    if not path.is_absolute() or path.suffix.lower() != ".sequ" or not path.is_file():
        raise ToolError("Use an absolute path to an existing local .sequ file")
    path = path.resolve()
    with path.open("rb") as handle:
        raw = handle.read(1_048_577)
    if len(raw) > 1_048_576:
        raise ToolError("Action package exceeds 1 MiB")
    try:
        source = raw.decode("utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig")
        if "<!DOCTYPE" in source.upper() or "<!ENTITY" in source.upper() or "\0" in source:
            raise ToolError("External and custom XML declarations are not supported")
        root = ET.fromstring(source)
    except (UnicodeError, ET.ParseError) as error:
        raise ToolError(f"Invalid Acrobat action XML: {error}") from error
    if root.tag != NS + "Workflow" or not root.get("title") or root.get("majorVersion") != "1":
        raise ToolError("Expected an Acrobat Workflow v1 package")
    return Workflow(path, raw, root)


def new_directory(value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        raise ToolError("Use an absolute output directory")
    path = path.resolve()
    if path.exists() or not path.parent.is_dir():
        raise ToolError("Choose a new directory inside an existing local directory")
    return path


def prepare_native(workflow: Workflow, sources: list[Path], output: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix=".guided-action-", dir=output.parent) as work:
        stage = Path(work) / "workspace"
        stage.mkdir()
        (stage / "inputs").mkdir()
        (stage / "outputs").mkdir()
        package = stage / workflow.path.name
        package.write_bytes(workflow.raw)
        files = []
        for index, source in enumerate(sources, 1):
            destination = Path("inputs") / f"{index:03d}.pdf"
            with source.open("rb") as incoming, (stage / destination).open("xb") as outgoing:
                shutil.copyfileobj(incoming, outgoing)
            files.append({"input": str(source), "staged": str(output / destination)})
        manifest = {**workflow.inspect(), "package": str(output / package.name),
                    "files": files, "output_dir": str(output / "outputs"), "mode": "acrobat_action_wizard",
                    "state": "prepared_for_native_playback"}
        (stage / "action-workspace.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        stage.rename(output)
        return manifest
