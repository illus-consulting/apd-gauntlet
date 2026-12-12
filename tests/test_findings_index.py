"""Issue #68: `rollup` writes a compact index of every finding it counts, so the
report writer can rank and summarise without reading files that exceed the Read
tool's limits, and can open one full record by its line range."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml
from apd_gauntlet.cli import main
from apd_gauntlet.synthesis import rollup
from apd_gauntlet.synthesis.findings_index import (
    INDEX_RELPATH,
    SUMMARY_LIMIT,
    TITLE_LIMIT,
    build_findings_index,
)
from apd_gauntlet.validate import build_registry, run_schema_pass
from click.testing import CliRunner
from jsonschema import Draft202012Validator

REPO = Path(__file__).resolve().parent.parent
EXAMPLE = REPO / "examples" / "apd-20260601-claim-event-bus" / "expected"
# The Read tool refuses a file over 256 KB and a chunk over 25,000 tokens.
READ_MAX_BYTES = 256_000
READ_MAX_TOKENS = 25_000


def _run(tmp_path: Path) -> Path:
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    return run


def _rolled_up(tmp_path: Path) -> tuple[Path, dict]:
    run = _run(tmp_path)
    result = CliRunner().invoke(main, ["rollup", str(run)])
    assert result.exit_code == 0, result.output
    return run, yaml.safe_load((run / INDEX_RELPATH).read_text(encoding="utf-8"))


def test_rollup_writes_an_index_of_every_finding_it_counts(tmp_path):
    run, index = _rolled_up(tmp_path)
    counted, _ = rollup._load_deduped(run)
    assert [e["id"] for e in index["findings"]] == [f["id"] for f in counted]
    assert index["count"] == len(counted) > 0
    metrics = yaml.safe_load((run / "40-synthesis" / "metrics.yaml").read_text(encoding="utf-8"))
    assert index["count"] == metrics["findings_total"]


def test_index_covers_all_three_finding_sets(tmp_path):
    _run_dir, index = _rolled_up(tmp_path)
    files = {e["file"] for e in index["findings"]}
    assert rollup.DEDUPED_FINDINGS in files
    assert files <= {rollup.DEDUPED_FINDINGS, *rollup.TIER4_FINDING_SOURCES.values()}
    for prefix, rel in rollup.TIER4_FINDING_SOURCES.items():
        for entry in index["findings"]:
            assert entry["id"].startswith(prefix) == (entry["file"] == rel), entry


def test_each_entry_carries_what_ranking_needs(tmp_path):
    run, index = _rolled_up(tmp_path)
    by_id = {f["id"]: f for f in rollup._load_deduped(run)[0]}
    for entry in index["findings"]:
        full = by_id[entry["id"]]
        for key in ("severity", "apd_goal", "disposition", "title"):
            assert entry.get(key) == full.get(key), (entry["id"], key)
        assert full["summary"].startswith(entry["summary"].rstrip("…"))


def test_line_range_reads_back_exactly_that_record(tmp_path):
    run, index = _rolled_up(tmp_path)
    by_id = {f["id"]: f for f in rollup._load_deduped(run)[0]}
    assert all("first_line" in e and "last_line" in e for e in index["findings"])
    for entry in index["findings"]:
        lines = (run / entry["file"]).read_text(encoding="utf-8").splitlines()
        chunk = "\n".join(lines[entry["first_line"] - 1:entry["last_line"]])
        (record,) = yaml.safe_load(chunk)      # the lines are one whole list item
        assert record == by_id[entry["id"]], entry["id"]


def test_index_is_valid_and_the_run_still_validates(tmp_path):
    run, index = _rolled_up(tmp_path)
    for rel in ("schemas", "tools/apd_gauntlet/data/schemas"):
        schema = json.loads((REPO / rel / "findings-index.schema.json").read_text("utf-8"))
        validator = Draft202012Validator(schema, registry=build_registry())
        assert [e.message for e in validator.iter_errors(index)] == []
        assert list(validator.iter_errors({**index, "surprise": 1})), rel
    assert run_schema_pass(run).is_clean


def test_index_is_deterministic(tmp_path):
    run, _index = _rolled_up(tmp_path)
    first = (run / INDEX_RELPATH).read_bytes()
    CliRunner().invoke(main, ["rollup", str(run)])
    assert (run / INDEX_RELPATH).read_bytes() == first


def _big_run(tmp_path: Path, count: int) -> Path:
    """A run whose deduped file holds `count` findings with long text in every field."""
    run = _run(tmp_path)
    path = run / rollup.DEDUPED_FINDINGS
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    template = doc["finding"][0]
    doc["finding"] = [
        {**template, "id": f"conf-{i:08x}", "title": "T" * 400, "summary": "word " * 400,
         "detail": "detail " * 600}
        for i in range(count)
    ]
    path.write_text(yaml.safe_dump(doc, sort_keys=False, width=100), encoding="utf-8")
    return run


# 100 findings is the acceptance bar of #68: it must fit even at three characters a
# token, which is pessimistic for English. 150 must fit at the usual three and a half.
@pytest.mark.parametrize("count, chars_per_token", [(100, 3.0), (150, 3.5)])
def test_index_of_a_large_corpus_fits_one_read(tmp_path, count, chars_per_token):
    run = _big_run(tmp_path, count)
    assert (run / rollup.DEDUPED_FINDINGS).stat().st_size > READ_MAX_BYTES   # the problem
    index = build_findings_index(run)
    assert index["count"] >= count
    text = yaml.safe_dump(index, sort_keys=False, allow_unicode=True, width=1000)
    assert len(text.encode("utf-8")) < READ_MAX_BYTES
    assert len(text) / chars_per_token < READ_MAX_TOKENS
    assert all(len(e["summary"]) <= SUMMARY_LIMIT and len(e["title"]) <= TITLE_LIMIT
               for e in index["findings"])
    long_ones = [e for e in index["findings"] if e["id"].startswith("conf-")]
    assert len(long_ones) == count and all(e["summary"].endswith("…") for e in long_ones)


def test_a_record_whose_lines_cannot_be_found_has_no_line_range(tmp_path):
    run = _run(tmp_path)
    path = run / rollup.DEDUPED_FINDINGS
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    # Flow style: every record on the one line, so no line range singles one out.
    path.write_text(json.dumps(doc), encoding="utf-8")
    index = build_findings_index(run)
    deduped = [e for e in index["findings"] if e["file"] == rollup.DEDUPED_FINDINGS]
    assert deduped and all("first_line" not in e and "last_line" not in e for e in deduped)


# --- the writer is pointed at the index, and its definition names no bare file ---

WRITER = REPO / ".claude" / "agents" / "apd-report-writer.md"
RUNNER = REPO / ".claude" / "workflows" / "apd-gauntlet.js"


def test_writer_reads_the_index_and_is_told_how_to_open_a_record():
    text = WRITER.read_text(encoding="utf-8")
    inputs = text.split("## Inputs")[1].split("\n## ")[0]
    assert INDEX_RELPATH in inputs
    assert "first_line" in inputs and "last_line" in inputs
    assert "never read" in " ".join(inputs.split()).lower()


def test_writer_definition_has_no_bare_file_names():
    import re

    text = WRITER.read_text(encoding="utf-8")
    names = re.findall(r"`([^`\s]*\.(?:ya?ml|md|json|py|js))`", text)
    # .apd-run.yaml sits at the run root, so its bare name is its run-relative path.
    bare = sorted({n for n in names if "/" not in n and n != ".apd-run.yaml"})
    assert bare == []
    assert "validate.py" not in text
    assert "You do not run the validator" in " ".join(text.split())


def test_workflow_points_the_writer_at_the_index_and_rollup_declares_it():
    import re

    text = RUNNER.read_text(encoding="utf-8")
    prompt = re.search(
        r"await llmStep\('apd-report-writer',([\s\S]*?)label: 'report-writer-attempt-0'", text
    ).group(1)
    assert INDEX_RELPATH in prompt
    step = re.search(
        # On the 2.0 line the rollup runs inside the post-tier4 composite step.
        r"pyStep\('post-tier4', \{ phase: 'synthesis-rollup', label: 'post-tier4',([\s\S]*?)\}\);",
        text
    ).group(1)
    assert "findings-index.yaml" in step
