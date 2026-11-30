"""A finding may name the trust boundaries it sits on (``trust_boundaries``).

The field is optional. It carries ``boundary_id`` values from
``00-context/asset-inventory.yaml`` so downstream tools can place a finding on
a boundary without re-reading the artifacts.
"""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml
from apd_gauntlet.synthesis.apply import apply_clusters
from apd_gauntlet.validate import (
    build_registry,
    extract_records,
    run_cross_file_pass,
    run_schema_pass,
)
from jsonschema import Draft202012Validator

from tests.test_cli_apply_clusters import _scaffold_two_finding_run

REPO = Path(__file__).resolve().parent.parent
EXAMPLE = REPO / "examples" / "apd-20260601-claim-event-bus" / "expected"
FINDING_FULL = REPO / "tests" / "fixtures" / "valid" / "finding-full.yaml"


def _validator() -> Draft202012Validator:
    registry = build_registry()
    schema = registry.get_or_retrieve(
        "https://github.com/illusconsulting/apd-gauntlet/schemas/finding.schema.json"
    ).value.contents
    return Draft202012Validator(schema, registry=registry)


def _finding() -> dict:
    doc = yaml.safe_load(FINDING_FULL.read_text(encoding="utf-8"))
    return extract_records(doc, "finding")[0]


def test_fixture_is_valid_without_the_field():
    assert not list(_validator().iter_errors(_finding()))


def test_schema_accepts_trust_boundaries():
    rec = _finding()
    rec["trust_boundaries"] = ["tb-11223344", "tb-aabbccdd"]
    assert not list(_validator().iter_errors(rec))


@pytest.mark.parametrize(
    "bad",
    [["external_to_ingress"], ["tb-1122"], ["tb-11223344", "tb-11223344"], "tb-11223344"],
)
def test_schema_rejects_malformed_trust_boundaries(bad):
    rec = _finding()
    rec["trust_boundaries"] = bad
    assert list(_validator().iter_errors(rec))


def test_merge_unions_trust_boundaries(tmp_path):
    run = _scaffold_two_finding_run(tmp_path)
    for rel, ids in (
        ("30-auditability/non_repudiation.findings.yaml", ["tb-22222222", "tb-11111111"]),
        ("30-auditability/immutability.findings.yaml", ["tb-11111111"]),
    ):
        path = run / rel
        doc = yaml.safe_load(path.read_text())
        doc["finding"][0]["trust_boundaries"] = ids
        path.write_text(yaml.safe_dump(doc, sort_keys=False))
    result = apply_clusters(run)
    merged = next(f for f in result.findings if f.get("agent") == "synthesizer")
    assert merged["trust_boundaries"] == ["tb-11111111", "tb-22222222"]


def test_merge_omits_trust_boundaries_when_sources_have_none(tmp_path):
    run = _scaffold_two_finding_run(tmp_path)
    merged = next(f for f in apply_clusters(run).findings if f.get("agent") == "synthesizer")
    assert "trust_boundaries" not in merged


def _example_with(tmp_path, boundary_ids):
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    path = run / "10-trustworthiness" / "confidentiality.findings.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    doc["finding"][0]["trust_boundaries"] = boundary_ids
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return run


def test_cross_file_pass_accepts_known_boundary(tmp_path):
    inv_path = EXAMPLE / "00-context" / "asset-inventory.yaml"
    inv = yaml.safe_load(inv_path.read_text(encoding="utf-8"))
    known = inv["trust_boundaries"][0]["boundary_id"]
    run = _example_with(tmp_path, [known])
    assert run_schema_pass(run).is_clean
    assert not [v for v in run_cross_file_pass(run).errors if "trust_boundaries" in v.message]


def test_cross_file_pass_rejects_unknown_boundary(tmp_path):
    run = _example_with(tmp_path, ["tb-deadbeef"])
    errors = [v for v in run_cross_file_pass(run).errors if "trust_boundaries" in v.message]
    assert len(errors) == 1
    assert "tb-deadbeef" in errors[0].message
