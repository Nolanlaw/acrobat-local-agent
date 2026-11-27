"""Native Acrobat Preflight calls scoped to private documents."""

from __future__ import annotations

import json
import shutil
import tempfile
from contextlib import contextmanager
from pathlib import Path


class AcrobatPreflightError(RuntimeError):
    pass


@contextmanager
def _active_document(path: Path):
    # AFormAut executes in the active AVDoc. Only open controller-owned paths,
    # and verify the active path inside the same JavaScript invocation.
    import win32com.client
    from acrobat_mcp import com_scope

    with com_scope():
        app = view = forms = None
        opened = False
        try:
            # The Forms plug-in registers its OLE class when AcroExch.App starts.
            # Keep that application proxy alive for the lifetime of the view.
            app = win32com.client.Dispatch("AcroExch.App")
            view = win32com.client.Dispatch("AcroExch.AVDoc")
            opened = bool(view.Open(str(path), ""))
            if not opened:
                raise AcrobatPreflightError(f"Acrobat could not open private copy: {path.name}")
            view.BringToFront()
            forms = win32com.client.Dispatch("AFormAut.App")
            yield view, forms
        finally:
            if opened:
                view.Close(True)
            forms = view = app = None


def _execute(forms, path: Path, body: str):
    filename = path.resolve().as_posix()
    if len(filename) > 2 and filename[1:3] == ":/":
        filename = "/" + filename[0] + filename[2:]
    expected = json.dumps(filename.lower())
    script = f"""
        event.value = JSON.stringify((function () {{
            if (String(this.path).toLowerCase() !== {expected})
                return {{"error": "Active Acrobat document differs from the private test copy"}};
            try {{
                {body}
            }} catch (err) {{
                return {{"error": String(err)}};
            }}
        }}).call(this));
    """
    result = forms.Fields.ExecuteThisJavascript(script)
    try:
        payload = json.loads(result)
    except (TypeError, ValueError) as error:
        raise AcrobatPreflightError("Acrobat JavaScript returned no decodable result") from error
    if isinstance(payload, dict) and "error" in payload:
        raise AcrobatPreflightError(payload["error"])
    return payload


def evaluate_on_copy(source: Path, script: str):
    """Read via Acrobat JS in a private AVDoc and discard that AVDoc."""
    with tempfile.TemporaryDirectory(prefix="acrobat-preflight-") as workspace:
        copy = Path(workspace).resolve() / "document.pdf"
        shutil.copyfile(source, copy)
        with _active_document(copy) as (_, forms):
            return _execute(forms, copy, script)


_DESCRIBE = """function describe(profile) {
    return {name: String(profile.name), description: String(profile.description),
            has_checks: Boolean(profile.hasChecks), has_fixups: Boolean(profile.hasFixups)};
}"""

_RESULT = """return {profile: describe(profile), dirty_before: before, dirty_after: Boolean(this.dirty),
    js_context: String(event.type), viewer: String(app.viewerType), viewer_version: app.viewerVersion,
    errors: result.numErrors, warnings: result.numWarnings, infos: result.numInfos,
    fixed: result.numFixed, not_fixed: result.numNotFixed,
    audit_profile_fingerprint: audit ? String(audit.profile_fingerprint || "") : null};"""


class AcrobatPreflight:
    def profile_catalog(self, source: Path, name: str | None = None) -> dict:
        """Enumerate exposed profile descriptors and verify exact name lookup."""
        return evaluate_on_copy(source, f"""
            {_DESCRIBE}
            var profiles = [];
            var count = Preflight.getNumProfiles();
            for (var i = 0; i < count; i++) {{
                var profile = Preflight.getNthProfile(i);
                if (profile) profiles.push(describe(profile));
            }}
            var requested = {json.dumps(name)};
            if (!requested && profiles.length) {{
                requested = profiles[0].name;
                for (var j = 0; j < profiles.length; j++) {{
                    if (profiles[j].has_checks && /PDF\\/X[- ]?4/i.test(profiles[j].name)) {{
                        requested = profiles[j].name;
                        break;
                    }}
                }}
            }}
            var selected = requested ? Preflight.getProfileByName(requested) : null;
            var audit = this.getPreflightAuditTrail();
            var fingerprint = audit ? String(audit.profile_fingerprint || "") : null;
            var auditProfile = fingerprint ? Preflight.getProfileByFingerPrint(fingerprint) : null;
            return {{count: count, profiles: profiles, requested: requested,
                    by_name: selected ? describe(selected) : null, audit_profile_fingerprint: fingerprint,
                    by_audit_fingerprint: auditProfile ? describe(auditProfile) : null}};
        """)

    def preflight_check(self, source: Path, profile: str, *, installed: bool, bOmitFixups: bool,
                        fingerprint: str | None = None) -> dict:
        if bOmitFixups is not True:
            raise ValueError("Read-only Preflight requires bOmitFixups=True")
        lookup = "getProfileByFingerPrint" if fingerprint else "getProfileByName" if installed else "createComplianceProfile"
        return evaluate_on_copy(source, f"""
            {_DESCRIBE}
            var profile = Preflight.{lookup}({json.dumps(fingerprint or profile)});
            if (!profile || !profile.hasChecks)
                throw new Error("Acrobat Preflight check profile unavailable");
            if ({json.dumps(bool(fingerprint))} && String(profile.name) !== {json.dumps(profile)})
                throw new Error("Acrobat profile name and fingerprint differ");
            var before = Boolean(this.dirty);
            // bOmitFixups is the second positional argument.
            var result = this.preflight(profile, true);
            var audit = this.getPreflightAuditTrail();
            {_RESULT}
        """)

    def preflight_fix(self, target: Path, profile: str, *, bOmitFixups: bool) -> dict:
        """Apply an installed profile to a staged path received from the controller."""
        if bOmitFixups is not False:
            raise ValueError("Preflight fix requires bOmitFixups=False")
        from acrobat_mcp import PD_SAVE_FULL

        with _active_document(target) as (view, forms):
            report = _execute(forms, target, f"""
                {_DESCRIBE}
                var profile = Preflight.getProfileByName({json.dumps(profile)});
                if (!profile || !profile.hasFixups)
                    throw new Error("Acrobat Preflight fix profile unavailable");
                var before = Boolean(this.dirty);
                if (before) throw new Error("Staged document already has unsaved edits");
                // bOmitFixups is the second positional argument.
                var result = this.preflight(profile, false);
                var audit = this.getPreflightAuditTrail();
                {_RESULT}
            """)
            if report["fixed"] or report["dirty_after"]:
                document = view.GetPDDoc()
                try:
                    if not document.Save(PD_SAVE_FULL, str(target)):
                        raise AcrobatPreflightError("Acrobat could not save the authorized staged file")
                finally:
                    document = None
        return report
