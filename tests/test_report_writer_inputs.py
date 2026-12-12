"""Issue #65: the report writer must be told to read every finding file the rollup
counts into metrics.yaml, or its narrative omits findings the counts include."""
from __future__ import annotations

import pathlib
import re
import shutil

import yaml
from apd_gauntlet.synthesis import rollup

REPO = pathlib.Path(__file__).resolve().parent.parent
RUNNER = REPO / ".claude" / "workflows" / "apd-gauntlet.js"
WRITER = REPO / ".claude" / "agents" / "apd-report-writer.md"
EXAMPLE = REPO / "examples" / "apd-20260601-claim-event-bus" / "expected"


def _counted_sources() -> list[str]:
    return [rollup.DEDUPED_FINDINGS, *rollup.TIER4_FINDING_SOURCES.values()]


def test_rollup_counts_a_finding_from_every_declared_source(tmp_path):
    """The declared table cannot lie: a finding dropped at each declared path, with
    its declared id prefix, is in the corpus the rollup counts."""
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    planted = []
    for prefix, rel in rollup.TIER4_FINDING_SOURCES.items():
        path = run / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        fid = f"{prefix}0123abcd"
        path.write_text(yaml.safe_dump({"schema_version": 1, "finding": [{"id": fid}]}),
                        encoding="utf-8")
        planted.append(fid)
    findings, _ = rollup._load_deduped(run)
    ids = {f.get("id") for f in findings}
    assert set(planted) <= ids
    deduped = yaml.safe_load((run / rollup.DEDUPED_FINDINGS).read_text(encoding="utf-8"))
    assert {f["id"] for f in deduped["finding"]} <= ids


def test_declared_sources_are_the_three_known_files():
    assert _counted_sources() == [
        "40-synthesis/deduped-findings.yaml",
        "40-synthesis/attack-path.findings.yaml",
        "40-threat-model/threat-model.findings.yaml",
    ]


def test_workflow_prompt_names_every_counted_finding_file():
    text = RUNNER.read_text(encoding="utf-8")
    match = re.search(
        r"await llmStep\('apd-report-writer',([\s\S]*?)label: 'report-writer-attempt-0'", text)
    assert match, "report-writer-attempt-0 dispatch not found"
    prompt = match.group(1)
    missing = [rel for rel in _counted_sources() if rel not in prompt]
    assert missing == [], f"report-writer prompt does not name: {missing}"


def test_writer_definition_names_every_counted_finding_file():
    text = WRITER.read_text(encoding="utf-8")
    # On the 2.0 line the description is one line of at most 160 characters that says
    # who dispatches the agent (lint-agents), so the Inputs list is what names the files.
    inputs = text.split("## Inputs")[1].split("\n## ")[0]
    for rel in _counted_sources():
        assert rel in inputs, f"Inputs list does not name {rel}"
