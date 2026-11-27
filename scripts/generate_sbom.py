"""Generate the Windows CPython CycloneDX 1.6 SBOM from installed wheel metadata."""

import argparse
from collections import defaultdict, deque
from hashlib import file_digest
from importlib.metadata import distributions
from importlib.util import find_spec
import json
from pathlib import Path
import platform
import re
import sys

from packaging.licenses import InvalidLicenseExpression, canonicalize_license_expression
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name


ROOT = Path(__file__).resolve().parents[1]
APPLICATION = "acrobat-local-agent"

# Ambiguous pre-PEP-639 metadata is resolved against the named wheel/release notices.
LEGACY_LICENSES = {
    ("colorama", "0.4.6"): ("BSD-3-Clause", "colorama dist-info/LICENSE.txt"),
    ("numpy", "2.2.6"): ("BSD-3-Clause", "NumPy dist-info/LICENSE.txt (main project)"),
    ("pypdfium2", "5.15.2"): ("Apache-2.0 OR BSD-3-Clause", "pypdfium2 dist-info/licenses/LICENSES"),
    ("pywin32", "312"): ("BSD-3-Clause", "pywin32 dist-info/licenses/win32/License.txt (main project)"),
}
OLD_LICENSE_NAMES = {
    "Apache 2.0": "Apache-2.0",
    "MIT License": "MIT",
    "3-Clause BSD License": "BSD-3-Clause",
}


def properties(**values):
    return [{"name": f"acrobat:{name}", "value": str(value)} for name, value in values.items()]


def requirements(path):
    rows = path.read_text(encoding="utf-8").splitlines()
    return [Requirement(row) for line in rows if (row := line.partition("#")[0].strip()) and not row.startswith("-r ")]


def resolve(installed, roots):
    edges = defaultdict(set)
    pending = deque((None, requirement) for requirement in roots)
    processed = set()
    while pending:
        owner, requirement = pending.popleft()
        name = canonicalize_name(requirement.name)
        distro = installed.get(name)
        if distro is None or not requirement.specifier.contains(distro.version, prereleases=True):
            raise ValueError(f"Missing or incompatible distribution for {requirement}")
        if owner is not None:
            edges[owner].add(name)
        edges[name]
        for extra in ("", *sorted(requirement.extras)):
            if (name, extra) in processed:
                continue
            processed.add((name, extra))
            for text in distro.requires or []:
                key = Requirement(text)
                if key.marker is None or key.marker.evaluate({"extra": extra}):
                    pending.append((name, key))
    return edges


def evidence_files(distro):
    for entry in sorted(distro.files or ()):
        lowered = entry.as_posix().lower()
        if (not entry.is_absolute() and ".." not in entry.parts
                and ("license" in lowered or "copying" in lowered or "notice" in lowered)
                and not lowered.endswith((".py", ".pyc", ".pyd", ".dll"))):
            yield entry.as_posix()


def license_for(name, distro):
    meta = distro.metadata
    exact = meta.get("License-Expression")
    if exact:
        expression, basis = exact, "installed METADATA License-Expression"
    elif (name, distro.version) in LEGACY_LICENSES:
        expression, basis = LEGACY_LICENSES[name, distro.version]
    else:
        declared = meta.get("License", "").strip()
        expression, basis = OLD_LICENSE_NAMES.get(declared, declared), "installed METADATA License"
    try:
        return canonicalize_license_expression(expression), basis
    except InvalidLicenseExpression as error:
        raise ValueError(f"Review the license for {name}=={distro.version}") from error


def hash_path(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def wheel_ref(name, distro):
    return f"pkg:pypi/{name}@{distro.version}"


def package(name, distro, scope, direct):
    expression, basis = license_for(name, distro)
    reference = wheel_ref(name, distro)
    docs = list(evidence_files(distro))
    return {
        "type": "library", "bom-ref": reference, "purl": reference, "name": name, "version": distro.version,
        "scope": scope, "licenses": [{"expression": expression}],
        "properties": properties(license_basis=basis, direct_dependency=str(direct).lower(),
                                 wheel_notices=json.dumps(docs, separators=(",", ":"))),
    }


def native_component(ref, name, version, license_expression, paths, distro, source, **metadata):
    row = {"type": "library", "bom-ref": ref, "name": name, "scope": "required",
           "licenses": [{"expression": canonicalize_license_expression(license_expression)}],
           "externalReferences": [{"type": "website", "url": source}],
           "properties": properties(files=json.dumps([p.as_posix() for p in paths]), **metadata),
           "hashes": [{"alg": "SHA-256", "content": hash_path(distro.locate_file(path))} for path in paths]}
    if version:
        row["version"] = version
    return row


def windows_native(installed):
    import cv2
    import pikepdf
    import shapely

    def paths_in(distro, match):
        return sorted(path for path in distro.files or () if re.fullmatch(match, path.as_posix(), re.I))

    opencv = installed["opencv-python"]
    ffmpeg = paths_in(opencv, r"cv2/opencv_videoio_ffmpeg.*\.dll")
    notice = opencv.locate_file("cv2/LICENSE-3RD-PARTY.txt").read_text(encoding="utf-8")
    if len(ffmpeg) != 1 or "FFmpeg is redistributed" not in notice or "Version 2.1" not in notice:
        raise ValueError("Review the Windows OpenCV FFmpeg binary and its wheel notice")
    av_versions = {label: version for label, version in re.findall(
        r"^\s*(avcodec|avformat|avutil|swscale):\s+YES \(([^)]+)\)", cv2.getBuildInformation(), re.M
    )}
    if len(av_versions) != 4:
        raise ValueError("OpenCV FFmpeg library versions could not be read from build information")
    pdfium = installed["pypdfium2"]
    info = json.loads(pdfium.locate_file("pypdfium2_raw/version.json").read_text(encoding="utf-8"))
    core_version = ".".join(str(info[piece]) for piece in ("major", "minor", "build", "patch"))
    qpdf = installed["pikepdf"]
    geos = installed["shapely"]
    native = [
        ("opencv-python", native_component(
            "native:opencv-ffmpeg", "FFmpeg for OpenCV video I/O", None, "LGPL-2.1-or-later", ffmpeg, opencv,
            "https://www.ffmpeg.org/legal.html", license_notice="cv2/LICENSE-3RD-PARTY.txt",
            library_versions=json.dumps(av_versions, sort_keys=True), version_basis="OpenCV build information",
        )),
        ("pypdfium2", native_component(
            "native:pdfium", "PDFium", core_version, "BSD-3-Clause", paths_in(pdfium, r"pypdfium2_raw/pdfium\.dll"),
            pdfium, "https://pdfium.googlesource.com/pdfium/", version_basis="pypdfium2_raw/version.json",
            license_notice="See the wheel's BUILD_LICENSES directory for PDFium and bundled library notices",
        )),
        ("pikepdf", native_component(
            "native:qpdf", "qpdf", pikepdf.__libqpdf_version__, "Apache-2.0",
            paths_in(qpdf, r"pikepdf\.libs/qpdf.*\.dll"), qpdf, "https://github.com/qpdf/qpdf",
        )),
        ("shapely", native_component(
            "native:geos", "GEOS", shapely.geos_version_string, "LGPL-2.1-or-later",
            paths_in(geos, r"shapely\.libs/geos.*\.dll"), geos, "https://libgeos.org/",
            license_notice="Shapely dist-info/licenses/LICENSE_GEOS",
        )),
    ]
    if any(not row["hashes"] for _, row in native):
        raise ValueError("The expected Windows wheel binaries were not found")
    return native


def generate():
    if sys.platform != "win32" or platform.machine().lower() not in {"amd64", "x86_64"}:
        raise ValueError("Use the Windows x64 release environment to generate this SBOM")
    installed = {canonicalize_name(d.metadata["Name"]): d for d in distributions()}
    forbidden = {"pymupdf", "pymupdfb", "fitz"} & installed.keys()
    if forbidden or any(find_spec(name) is not None for name in ("pymupdf", "fitz")):
        raise ValueError("The environment contains a forbidden MuPDF binding")
    runtime = requirements(ROOT / "requirements.txt")
    extras = requirements(ROOT / "benchmarks" / "requirements.txt")
    runtime_graph = resolve(installed, runtime)
    graph = resolve(installed, runtime + extras)
    direct = {canonicalize_name(req.name) for req in runtime + extras}
    refs = {name: wheel_ref(name, installed[name]) for name in graph}
    components = [package(name, installed[name], "required" if name in runtime_graph else "optional", name in direct)
                  for name in sorted(graph)]
    dependencies = {ref: {refs[child] for child in graph[name]} for name, ref in refs.items()}
    dependencies[APPLICATION] = {refs[name] for name in direct}
    for owner, component in windows_native(installed):
        components.append(component)
        ref = component["bom-ref"]
        dependencies[refs[owner]].add(ref)
        dependencies[ref] = set()
    components.append({
        "type": "application", "bom-ref": "external:verapdf", "name": "veraPDF CLI / validation library",
        "scope": "optional", "licenses": [{"expression": "GPL-3.0-or-later OR MPL-2.0"}],
        "externalReferences": [{"type": "website", "url": "https://github.com/veraPDF/veraPDF-library#licensing"}],
        "properties": properties(distribution="external; omitted from the Python release environment"),
    })
    dependencies["external:verapdf"] = set()
    python_version = f"{sys.version_info.major}.{sys.version_info.minor}"
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX",
        "specVersion": "1.6", "version": 1,
        "metadata": {
            "component": {"type": "application", "bom-ref": APPLICATION, "name": "Acrobat Local Agent"},
            "properties": properties(
                environment=f"Windows x64, CPython {python_version}",
                inventory_scope="Base and benchmark dependency closure; selected observed native wheel components",
                python_distributions=len(graph), pymupdf_family_distributions=0, fitz_importable="false",
                external_esig_dss="not bundled", adobe_acrobat="host installation, not bundled",
                license_scope="Python licenses cover the named projects. See each wheel's bundled notices for third-party code.",
                pyhanko_dependency_root=refs["pyhanko"], pyhanko_external_trust="site configuration",
            ),
        },
        "components": components,
        "dependencies": [{"ref": ref, "dependsOn": sorted(children)} for ref, children in sorted(dependencies.items())],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "SBOM.json")
    parser.add_argument("--check", action="store_true", help="Compare against the output file without writing")
    args = parser.parse_args(argv)
    try:
        text = json.dumps(generate(), indent=2, ensure_ascii=True) + "\n"
        if args.check:
            if args.output.read_text(encoding="utf-8") != text:
                print("SBOM differs from the installed versions, license metadata, or Windows wheel binaries", file=sys.stderr)
                return 1
            print("SBOM matches the installed Windows release environment")
        else:
            args.output.write_text(text, encoding="utf-8", newline="\n")
            print(f"Generated {args.output.name}")
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
