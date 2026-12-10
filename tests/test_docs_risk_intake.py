"""The docs say build-report writes the risk intake and how to skip it."""
from __future__ import annotations

import pathlib

REPO = pathlib.Path(__file__).parent.parent


def test_docs_say_build_report_writes_the_intake():
    export_doc = (REPO / "docs" / "risk-intake-export.md").read_text(encoding="utf-8")
    assert "build-report" in export_doc and "--no-risk-intake" in export_doc
    # --out skips the intake wherever it points, including inside the run folder,
    # so the docs must not promise that the run folder stays untouched.
    assert "writes nothing into the run folder" not in export_doc
    assert "`build-report --out <dir>` does not write the intake" in export_doc
    running = (REPO / "docs" / "running-the-gauntlet.md").read_text(encoding="utf-8")
    assert "--no-risk-intake" in running
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased = changelog.split("## [Unreleased]")[1].split("\n## [")[0]
    assert "build-report" in unreleased and "risk-intake.json" in unreleased
