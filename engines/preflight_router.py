"""Compliance routing and separate contracts for read-only checks and staged fixes."""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from core.controller_auth import ControllerAuthorization
from core.session import file_identity
from .acrobat_preflight import AcrobatPreflight
from .pdfx_structure import inspect_pdfx_structure


class PreflightError(RuntimeError):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(f"{code}: {message}")


_VERAPDF_PROFILES = {
    **{f"pdf/a-{key}": key for key in ("1a", "1b", "2a", "2b", "2u", "3a", "3b", "3u", "4", "4e", "4f")},
    "pdf/ua-1": "ua1", "pdf/ua-2": "ua2",
    "wtpdf": "wt1a", "wtpdf-1.0-accessibility": "wt1a", "wtpdf-1.0-reuse": "wt1r",
}

# Exact standard keys published for Acrobat's createComplianceProfile API.
_ACROBAT_KEYS = {key.lower(): key for key in (
    "PDF/X-1a:2001", "PDF/X-1a:2003", "PDF/X-3:2002", "PDF/X-3:2003", "PDF/X-4:2008",
    "PDF/X-4p:2008", "PDF/X-5g:2008", "PDF/X-5n:2008", "PDF/X-5pg:2008",
)}


@dataclass(frozen=True)
class ValidationRoute:
    standard: str
    engine: str
    profile: str | None


def route_standard(standard: str) -> ValidationRoute:
    key = standard.strip().lower()
    if re.fullmatch(r"pdf/x(?:-\d+[a-z]*(?::\d{4})?)?", key):
        return ValidationRoute(key, "acrobat_preflight", _ACROBAT_KEYS.get(key))
    if key in _VERAPDF_PROFILES or key in ("pdf/a", "pdf/ua"):
        return ValidationRoute(key, "verapdf", _VERAPDF_PROFILES.get(key))
    raise PreflightError("UNSUPPORTED_STANDARD", f"Unsupported validation standard: {standard}")


def find_verapdf(executable: Path | None = None) -> str | None:
    return shutil.which(str(executable) if executable is not None else "verapdf")


def _verapdf_check(source: Path, executable: str, flavour: str, timeout: float) -> dict:
    # The Windows launcher can be a .bat. Pass a fixed filename and argument
    # list so a filename provided by a caller never reaches the command shell.
    with tempfile.TemporaryDirectory(prefix="acrobat-verapdf-") as directory:
        shutil.copyfile(source, Path(directory) / "document.pdf")
        try:
            result = subprocess.run([executable, "--format", "xml", "--flavour", flavour, "document.pdf"],
                                    cwd=directory, capture_output=True, timeout=timeout, check=False)
        except subprocess.TimeoutExpired as error:
            raise PreflightError("VALIDATOR_TIMEOUT", "veraPDF did not return before the timeout") from error
        except OSError as error:
            raise PreflightError("VALIDATOR_FAILED", f"veraPDF could not start: {error}") from error
    try:
        xml = ET.fromstring(result.stdout)
        reports = xml.findall(".//{*}validationReport")
        summary = xml.find(".//{*}batchSummary")
        if len(reports) != 1 or summary is None or any(
            summary.get(key, "0") != "0" for key in ("failedToParse", "encrypted", "outOfMemory", "veraExceptions")
        ):
            raise ValueError("Missing validation report or failed job")
        report = reports[0]
        passed = report.attrib["isCompliant"]
        if passed not in ("true", "false") or result.returncode != 0 and (passed != "false" or result.returncode != 1):
            raise ValueError("Unexpected validation result")
    except (ET.ParseError, KeyError, ValueError) as error:
        raise PreflightError("VALIDATOR_FAILED", f"veraPDF did not produce one usable report (exit {result.returncode})") from error
    return {"compliant": passed == "true", "exit_code": result.returncode, "profile_name": report.get("profileName")}


def preflight_fix_operation(standard: str, profile_name: str) -> str:
    if not profile_name.strip():
        raise PreflightError("VALIDATOR_PROFILE_REQUIRED", "Choose an installed Acrobat fix profile by exact name")
    return f"preflight_fix|{route_standard(standard).standard}|{profile_name}"


class PreflightRouter:
    def __init__(self, *, acrobat: AcrobatPreflight | None = None,
                 verapdf: Path | None = None, timeout: float = 120):
        self.acrobat = acrobat if acrobat is not None else AcrobatPreflight()
        self.verapdf = verapdf
        self.timeout = timeout

    def workflow_check(self, source: Path, profile_name: str, *, fingerprint=None, dictionary_key=None) -> dict:
        """Run an exact installed Acrobat profile with fixups omitted."""
        before = file_identity(source)
        keywords = {"fingerprint": fingerprint} if fingerprint else {}
        result = self.acrobat.preflight_check(source, profile_name, installed=True, bOmitFixups=True, **keywords)
        errors = result.get("errors")
        if (type(errors) is not int or errors < 0 or result.get("fixed") != 0
                or result.get("dirty_after") != result.get("dirty_before") or file_identity(source) != before):
            raise PreflightError("PREFLIGHT_CHECK_FAILED", "Profile check changed the input or returned incomplete evidence")
        return {"engine": "acrobat_preflight", "mode": "check_only", "bOmitFixups": True,
                "profile": profile_name, "fingerprint": fingerprint, "dictionary_key": dictionary_key,
                "input_sha256": before.sha256, "acrobat": result}

    def check_only(self, source: Path, standard: str, *, profile_name: str | None = None) -> dict:
        route = route_standard(standard)
        before = file_identity(source)
        receipt = {"mode": "check_only", "engine": route.engine, "standard": route.standard}
        if route.engine == "verapdf":
            executable = find_verapdf(self.verapdf)
            if not executable:
                raise PreflightError("VALIDATOR_NOT_INSTALLED",
                                     "Install veraPDF CLI from https://verapdf.org/software/ and add it to PATH "
                                     "or configure the absolute launcher path")
            if route.profile is None or profile_name is not None:
                raise PreflightError("VALIDATOR_PROFILE_REQUIRED", "Specify a supported standard variant such as PDF/A-2b or PDF/UA-2")
            receipt.update(_verapdf_check(source, executable, route.profile, self.timeout))
            receipt["flavour"] = route.profile
            receipt["machine_checks_only"] = route.standard.startswith(("pdf/ua", "wtpdf"))
        else:
            profile = profile_name or route.profile
            if not profile:
                raise PreflightError("VALIDATOR_PROFILE_REQUIRED",
                                     "Specify an exact Acrobat compliance key (e.g. PDF/X-4:2008) or installed profile name")
            structure = inspect_pdfx_structure(source, route.standard)
            result = self.acrobat.preflight_check(source, profile, installed=profile_name is not None, bOmitFixups=True)
            errors = result.get("errors")
            if (type(errors) is not int or errors < 0 or result.get("fixed") != 0
                    or result.get("dirty_after") != result.get("dirty_before")):
                raise PreflightError("PREFLIGHT_CHECK_FAILED", "Acrobat returned incomplete evidence or changed the document during the check")
            # An arbitrary installed profile may check a subset. A standard
            # compliance profile is required for a positive conformance verdict.
            compliant = None
            if structure["passed"] is False or profile_name is None and errors:
                compliant = False
            elif profile_name is None and structure["passed"] is True:
                compliant = True
            receipt.update(bOmitFixups=True, profile=profile, compliant=compliant, acrobat=result, structure=structure)
        if file_identity(source) != before:
            raise PreflightError("SOURCE_CHANGED", "Source changed during read-only validation")
        receipt["input_sha256"] = before.sha256
        return receipt

    def fix_on_copy(self, source: Path, standard: str, *, profile_name: str, staged_target: Path,
                    job_id: str, token: str, authorization: ControllerAuthorization) -> dict:
        operation = preflight_fix_operation(standard, profile_name)
        before = file_identity(source)
        if source.samefile(staged_target):
            raise PreflightError("INVALID_STAGED_COPY", "Preflight fixes require a separate staged file")
        target = authorization.consume(token, job_id=job_id, input_sha256=before.sha256,
                                       staged_target=staged_target, allowed_op=operation)
        result = self.acrobat.preflight_fix(target, profile_name, bOmitFixups=False)
        if file_identity(source) != before:
            raise PreflightError("SOURCE_CHANGED", "Source changed while the staged fix was running")
        staged = file_identity(target)
        return {"mode": "fix_on_copy", "engine": "acrobat_preflight", "standard": route_standard(standard).standard,
                "bOmitFixups": False, "staged_target": str(target), "staged_sha256": staged.sha256, "acrobat": result}
