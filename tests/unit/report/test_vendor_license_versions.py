"""The license notice shipped with the report names the library versions that were
bundled. build.mjs used to hard-code them, so a dependency bump left the notice stale."""
from __future__ import annotations

import json
import pathlib

REPO = pathlib.Path(__file__).resolve().parents[3]
PACKAGE = REPO / "report-template" / ".build" / "package.json"
NOTICE = REPO / "tools" / "apd_gauntlet" / "data" / "report-template" / "vendor-licenses.txt"

LABELS = {
    "react": "React",
    "cytoscape": "Cytoscape.js",
    "cytoscape-dagre": "cytoscape-dagre",
    "cytoscape-fcose": "cytoscape-fcose",
}


def test_license_notice_names_the_bundled_library_versions() -> None:
    versions = json.loads(PACKAGE.read_text(encoding="utf-8"))["devDependencies"]
    notice = NOTICE.read_text(encoding="utf-8").splitlines()
    for package, label in LABELS.items():
        expected = f"{label} {versions[package]} — MIT — "
        assert any(line.startswith(expected) for line in notice), (
            f"vendor-licenses.txt does not start a line with {expected!r}")


def test_build_script_does_not_hard_code_library_versions() -> None:
    script = (REPO / "report-template" / ".build" / "build.mjs").read_text(encoding="utf-8")
    versions = json.loads(PACKAGE.read_text(encoding="utf-8"))["devDependencies"]
    for package in LABELS:
        assert f" {versions[package]} — MIT" not in script, package
    assert "devDependencies" in script
