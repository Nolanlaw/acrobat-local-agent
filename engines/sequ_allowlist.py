"""Compile sampled Acrobat Workflow v1 declarations without running embedded code."""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from guided_actions import METADATA_KEYS, NS, SAVE_TYPES, read_action
from .pdf_pipeline import (Encrypt, HeaderFooter, Metadata, OpenInfo, OptimizeStep, PdfOpPlan,
                           Preflight, Sanitize, Watermark, execute_plan, validate_plan)
from .redaction_sanitize import HIDDEN_INFO_OPTIONS

# Command and option names were read from Acrobat DC 26.001.21529's ENU
# built-in Action01--06 exports and the repository's metadata fixture.
NATIVE = {
    "GeneralInfo": "Acrobat Pro Action Wizard / Document Properties",
    "OpenInfo": "Acrobat Pro Action Wizard / Initial View",
    "RemoveHiddenInfo": "Acrobat Pro Action Wizard / Remove Hidden Information",
    "DocSecurity": "Acrobat Pro Action Wizard / Encrypt",
    "COMP:AddWatermark": "Acrobat Pro Action Wizard / Add Watermark",
    "COMP:AddHeadFoot": "Acrobat Pro Action Wizard / Add Header & Footer",
    "CALS:Preflight": "Acrobat Pro Preflight (pdf_session and pdf_preflight_fix for controller-authorized fixups)",
    "Scan:OPT": "Acrobat Pro Action Wizard / Optimize Scanned Documents",
    "Optimize": "Acrobat Pro Action Wizard / PDF Optimizer",
    "WorkflowPlaybackSaveFiles": "Acrobat Pro Action Wizard / Save",
}
REQUIRED = {
    "GeneralInfo": ["metadata values", "LeaveAsIs settings"],
    "OpenInfo": ["initial view values", "LeaveAsIs settings"],
    "RemoveHiddenInfo": sorted(HIDDEN_INFO_OPTIONS),
    "DocSecurity": ["owner_password", "user_password when HasUserPW", "AES-256 permissions"],
    "COMP:AddWatermark": ["decoration.text"],
    "COMP:AddHeadFoot": ["header.text or footer.text"],
    "CALS:Preflight": ["profile name", "omit fixups", "installed profile or standard"],
    "Scan:OPT": ["native scan/OCR preset"],
    "Optimize": ["lossless optimization options"],
    "WorkflowPlaybackSaveFiles": ["DocSaveDestType"],
}
PREFLIGHT_PREFIX = "CALS_PREFLIGHT_CMD_"
PROFILE_KEYS = {"PROFILE_NAME", "PROFILE_FINGERPRINT", "PROFILE_DICTKEY"}
NEUTRAL_PREFLIGHT = {**{f"{prefix}_{key}": 0 for prefix in ("ERR", "SUC") for key in ("ACT_TYPE", "EMB_AT", "REP_TYPE")},
                     "ERR_FOLDER": "", "SUC_FOLDER": "", "REP_DISPLAY": False}
VIEW_BOOLS = {"CenterWindow", "DisplayDocTitle", "FitWindow", "HideMenubar", "HideToolbar", "HideWindowUI"}
PAGE_MODES = {1: "UseNone", 2: "UseThumbs", 3: "UseOutlines", 4: "FullScreen", 5: "UseOC", 6: "UseAttachments"}
PAGE_LAYOUTS = {number: name for number, name in enumerate(
    ("SinglePage", "OneColumn", "TwoColumnLeft", "TwoColumnRight", "TwoPageLeft", "TwoPageRight"), 1)}
SAVE_DEFAULTS = {"AddToBaseName": False, "DontOverwrite": True, "EmbedIndex": False, "FileVariation": 0,
                 "HandleOutput": True, "InsertAfterBaseName": "", "InsertBeforeBaseName": "",
                 "NumbericNaming": False, "OptimizePDF": False, "PresetName": "", "RunPDFOptimizer": False}
SECURITY_TYPES = {"CryptHandler": ("atom",), "EncryptAttachmentsOnly": ("boolean",),
                  "EncryptionMethod": ("integer",), "HasOwnerPW": ("boolean",), "HasUserPW": ("boolean",),
                  "KeyLength": ("integer",), "PDPerms": ("integer",), "PlaintextMetadata": ("boolean",),
                  "Revision": ("integer",), "Version": ("integer",)}


class _Blocked(ValueError):
    def __init__(self, code, reason):
        self.code, self.reason = code, reason
        super().__init__(reason)


def _unsupported(reason):
    raise _Blocked("unsupported_options", reason)


def _required(reason):
    raise _Blocked("requires_user_prompt", reason)


def _value(item):
    if item.tag != NS + "Item" or len(item) or set(item.attrib) - {"name", "type", "value"}:
        _unsupported("Unexpected workflow option element")
    key, kind = item.get("name"), item.get("type")
    value = item.get("value")
    if not key or kind not in ("boolean", "integer", "double", "text", "string", "atom", "null"):
        _unsupported("Unknown workflow option name or type")
    if kind == "boolean":
        if value not in ("true", "false"):
            _unsupported("Invalid boolean option")
        parsed = value == "true"
    elif kind == "integer":
        if value is None or not re.fullmatch(r"-?\d{1,14}", value):
            _unsupported("Invalid integer option")
        parsed = int(value)
    elif kind == "double":
        try:
            parsed = float(value)
            if not math.isfinite(parsed):
                raise ValueError
        except (TypeError, ValueError):
            _unsupported("Invalid numeric option")
    elif kind == "null":
        if value not in (None, ""):
            _unsupported("Unexpected value on a null option")
        parsed = None
    else:
        parsed = value if value is not None else ""
    return key, kind, parsed


def _items(nodes):
    options = {}
    for node in nodes:
        key, kind, value = _value(node)
        if key in options:
            _unsupported("Duplicate workflow option")
        options[key] = (kind, value)
    return options


def _command_settings(element):
    if len(element) == 0:
        return {}, {}
    if len(element) != 1 or element[0].tag != NS + "Items" or element[0].attrib:
        _unsupported("Unexpected workflow settings wrapper")
    items, groups = [], {}
    for child in element[0]:
        if child.tag == NS + "Items":
            name = child.get("name")
            if not name or name in groups or set(child.attrib) != {"name"}:
                _unsupported("Unexpected workflow settings group")
            groups[name] = _items(child)
        else:
            items.append(child)
    return _items(items), groups


def _expect(options, schema):
    if set(options) - set(schema):
        _unsupported("Unknown option keys: " + ", ".join(sorted(set(options) - set(schema))))
    for key, (kind, _) in options.items():
        if kind not in schema[key]:
            _unsupported("Unexpected option type for " + key)
    return {key: value for key, (_, value) in options.items()}


def _leave(groups, allowed):
    if set(groups) - {"LeaveAsIs"}:
        _unsupported("Unexpected grouped options")
    return _expect(groups.get("LeaveAsIs", {}), {key: ("boolean",) for key in allowed})


def _parameters(overrides, key, alternatives=None):
    if not overrides or set(overrides) - (alternatives or {key}):
        _required("Supply explicit parameters for " + key)
    return overrides


def _compile_step(name, options, groups, override):
    if name == "GeneralInfo":
        leave = _leave(groups, METADATA_KEYS)
        values = _expect(options, {key: ("text", "null") for key in METADATA_KEYS})
        changes = {METADATA_KEYS[key]: value or "" for key, value in values.items() if not leave.get(key, False)}
        if override:
            changes.update(_parameters(override, "values")["values"])
        if not changes:
            _required("No explicit metadata values")
        return Metadata(values=changes)
    if name == "OpenInfo":
        schema = {**{key: ("boolean",) for key in VIEW_BOOLS | {"FullScreen", "ResetDest", "OpenAction"}},
                  "PageLayout": ("integer",), "PageMode": ("integer",), "PageNum": ("text",),
                  "Magnification": ("text",)}
        leave = _leave(groups, schema)
        values = {key: value for key, value in _expect(options, schema).items() if not leave.get(key, False)}
        if values.get("ResetDest", False) or values.get("OpenAction", False):
            _unsupported("Reset or custom open destinations require Acrobat")
        args = {"viewer_preferences": {key: value for key, value in values.items() if key in VIEW_BOOLS}}
        if values.get("PageMode", 0):
            if values["PageMode"] not in PAGE_MODES:
                _unsupported("Unknown Acrobat PageMode")
            args["page_mode"] = PAGE_MODES[values["PageMode"]]
        if values.get("FullScreen"):
            args["page_mode"] = "FullScreen"
        if values.get("PageLayout", 0):
            if values["PageLayout"] not in PAGE_LAYOUTS:
                _unsupported("Unknown Acrobat PageLayout")
            args["page_layout"] = PAGE_LAYOUTS[values["PageLayout"]]
        if "PageNum" in values:
            if not re.fullmatch(r"[1-9]\d{0,8}", values["PageNum"]):
                _unsupported("PageNum must be an explicit physical page")
            args["page"] = int(values["PageNum"])
        if "Magnification" in values:
            text = values["Magnification"]
            if not re.fullmatch(r"\d+(?:\.\d+)?%", text):
                _unsupported("Magnification must be an explicit percentage")
            args["magnification"] = float(text[:-1]) / 100
        if override:
            args.update(override)
        if not any(args.values()):
            _required("No explicit view settings")
        return OpenInfo.model_validate(args)
    if groups:
        _unsupported("This command's grouped settings are outside the sampled subset")
    if name == "RemoveHiddenInfo":
        selectors = _expect(options, {key: ("boolean",) for key in HIDDEN_INFO_OPTIONS})
        if override:
            selectors.update(_parameters(override, "selectors")["selectors"])
        if set(selectors) != HIDDEN_INFO_OPTIONS or any(type(value) is not bool for value in selectors.values()):
            _required("Specify all eleven hidden information selectors")
        return Sanitize(selectors=selectors)
    if name == "WorkflowPlaybackSaveFiles":
        schema = {"DocSaveDestType": ("string",)}
        schema.update({key: ("boolean",) if type(value) is bool else ("integer",) if type(value) is int else ("text",)
                       for key, value in SAVE_DEFAULTS.items()})
        values = _expect(options, schema)
        if override or values.get("DocSaveDestType") not in SAVE_TYPES:
            _unsupported("Only a final Save or Save As into the caller's output is supported")
        if any(values.get(key, expected) != expected for key, expected in SAVE_DEFAULTS.items()):
            _unsupported("Save contains an Acrobat naming, optimization preset, or batch-output directive")
        return None
    if name == "CALS:Preflight":
        schema = {**{key: ("text",) for key in PROFILE_KEYS},
                  "OMIT_FIXUPS": ("boolean",), "CHECK_FIX": ("boolean",),
                  **{key: ("boolean",) if type(value) is bool else ("integer",) if type(value) is int else ("text",)
                     for key, value in NEUTRAL_PREFLIGHT.items()}}
        values = _expect(options, {PREFLIGHT_PREFIX + key: types for key, types in schema.items()})
        values = {key.removeprefix(PREFLIGHT_PREFIX): value for key, value in values.items()}
        if any(values.get(key, default) != default for key, default in NEUTRAL_PREFLIGHT.items()):
            _unsupported("Preflight report, file handling, or display actions require Acrobat")
        if values.get("CHECK_FIX") is True or values.get("OMIT_FIXUPS") is not True:
            raise _Blocked("native_required", "Fixups require a controller-authorized Acrobat staged fix")
        name_value = values.get("PROFILE_NAME", "")
        if not name_value:
            _required("An exact installed Preflight profile name is required")
        data = {"profile_name": name_value, "fingerprint": values.get("PROFILE_FINGERPRINT"),
                "dictionary_key": values.get("PROFILE_DICTKEY")}
        if override:
            if set(override) != {"standard"} or any(data[key] for key in ("fingerprint", "dictionary_key")):
                _unsupported("A named or fingerprinted Acrobat profile is bound to the native engine")
            data.update(override)
        return Preflight.model_validate(data)
    if name == "DocSecurity":
        values = _expect(options, SECURITY_TYPES)
        if (values.get("CryptHandler", "Standard") != "Standard" or values.get("EncryptAttachmentsOnly", False)
                or values.get("PlaintextMetadata", False) or values.get("HasOwnerPW") is False):
            _unsupported("Only whole-document AES-256 with an owner password is supported")
        if not override or "owner_password" not in override:
            _required("Provide document passwords through the caller configuration")
        if values.get("HasUserPW") is True and not override.get("user_password"):
            _required("This security step requires a user password")
        if values.get("HasUserPW") is False and override.get("user_password"):
            _unsupported("User password conflicts with HasUserPW=false")
        data = dict(override)
        if values and (values.get("Revision"), values.get("Version"), values.get("KeyLength")) != (6, 5, 32):
            if data.pop("replace_legacy_with_aes256", False) is not True:
                _unsupported("Preset is not R6 AES-256. Explicitly replace it or use Acrobat.")
        else:
            data.pop("replace_legacy_with_aes256", None)
        if "PDPerms" in values and "permissions" not in data:
            mask = values["PDPerms"]
            data["permissions"] = {key: bool(mask & bit) for key, bit in (
                ("print_lowres", 4), ("modify_other", 8), ("extract", 16), ("modify_annotation", 32),
                ("modify_form", 256), ("modify_assembly", 1024), ("print_highres", 2048))}
        return Encrypt.model_validate(data)
    if options:
        _unsupported("Preset settings require Acrobat. The caller may configure an empty silent command explicitly.")
    if name == "COMP:AddWatermark":
        return Watermark.model_validate(_parameters(override, "decoration"))
    if name == "COMP:AddHeadFoot":
        return HeaderFooter.model_validate(_parameters(override, "header or footer", {"header", "footer", "bates"}))
    if name in ("Optimize", "Scan:OPT"):
        if name == "Scan:OPT":
            raise _Blocked("native_required", "Lossless PDF optimization cannot substitute for Acrobat scan optimization/OCR")
        return OptimizeStep.model_validate(_parameters(override, "options"))
    raise _Blocked("unsupported_step", "Command is outside the verified allowlist")


@dataclass
class CompiledSequence:
    sha256: str
    title: str
    rows: list[dict]
    plan: PdfOpPlan | None

    def report(self):
        blocked = [row for row in self.rows if row["status"] not in ("compiled", "save", "instruction")]
        return {"schema": "acrobat-sequ-compile/v1", "title": self.title, "sha256": self.sha256,
                "ready": self.plan is not None, "steps": self.rows, "blocked": blocked,
                "plan_schema": self.plan.schema_id if self.plan else None}


def compile_sequ(source: Path, *, overrides=None):
    workflow = read_action(str(source))
    overrides = overrides or {}
    if any(type(key) is not int or key < 1 or not isinstance(value, dict) for key, value in overrides.items()):
        raise ValueError("SEQU_OVERRIDES_REQUIRE_POSITIVE_STEP_NUMBERS")
    elements = []
    for group in workflow.root:
        if group.tag == NS + "Group":
            elements.extend(group)
        else:
            elements.append(group)
    rows, steps, used = [], [], set()
    for ordinal, element in enumerate(elements, 1):
        name = element.get("name") if element.tag == NS + "Command" else None
        name = name or element.tag.removeprefix(NS)
        is_prompted = element.get("promptUser", "false") != "false" or element.get("pauseBefore", "false") != "false"
        row = {"ordinal": ordinal, "step_id": name}
        override = overrides.get(ordinal, {})
        if ordinal in overrides:
            used.add(ordinal)
        try:
            if element.tag == NS + "Instruction" and not is_prompted and not override and not len(element):
                row["status"] = "instruction"
            elif element.tag != NS + "Command" or name not in NATIVE:
                raise _Blocked("unsupported_step", "No verified local mapping for this workflow step")
            elif is_prompted:
                _required("Acrobat prompt or pause is enabled")
            else:
                if set(element.attrib) - {"name", "pauseBefore", "promptUser"}:
                    _unsupported("Command has unrecognized attributes")
                options, groups = _command_settings(element)
                compiled = _compile_step(name, options, groups, override)
                if compiled is None:
                    remaining_commands = any(following.tag == NS + "Command" for following in elements[ordinal:])
                    if remaining_commands:
                        _unsupported("Save must be the final command")
                    row["status"], row["output"] = "save", "caller_output_path"
                else:
                    steps.append(compiled)
                    row["status"], row["operation"] = "compiled", compiled.op
                    if override:
                        row["caller_configured"] = True
        except _Blocked as error:
            row.update(status=error.code, reason=error.reason, native_entry=NATIVE.get(name, "Acrobat Pro Action Wizard"))
            if error.code == "requires_user_prompt":
                row["required_parameters"] = REQUIRED.get(name, [])
        except (ValidationError, TypeError, KeyError):
            row.update(status="invalid_options", reason="Caller parameters do not match the local operation schema",
                       native_entry=NATIVE.get(name, "Acrobat Pro Action Wizard"))
        rows.append(row)
    if unused := set(overrides) - used:
        for ordinal in sorted(unused):
            rows.append({"ordinal": ordinal, "step_id": "(missing)", "status": "invalid_options",
                         "reason": "Override has no corresponding workflow step"})
    plan = None
    if all(row["status"] in ("compiled", "save", "instruction") for row in rows) and steps:
        try:
            plan = validate_plan(PdfOpPlan(steps=steps))
        except ValueError:
            rows.append({"ordinal": len(elements) + 1, "step_id": "(plan)", "status": "invalid_order",
                         "reason": "Local save options must be final and unique",
                         "native_entry": "Acrobat Pro Action Wizard"})
    if not rows or not steps and all(row["status"] in ("save", "instruction") for row in rows):
        rows.append({"ordinal": len(elements) + 1, "step_id": "(plan)", "status": "unsupported_step",
                     "reason": "No executable local command", "native_entry": "Acrobat Pro Action Wizard"})
    return CompiledSequence(hashlib.sha256(workflow.raw).hexdigest(), workflow.title, rows, plan)


def execute_sequ(compiled, source, output, **kwargs):
    report = compiled.report()
    if compiled.plan is not None:
        report["job"] = execute_plan(source, output, compiled.plan, operation="pdf_action_sequ_compile", **kwargs)
    return report
