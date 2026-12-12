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

REPO = Path(__file__).resolve().parent.parent
EXAMPLE = REPO / "examples" / "apd-20260601-claim-event-bus" / "expected"
FINDING_FULL = REPO / "tests" / "fixtures" / "valid" / "finding-full.yaml"


def _scaffold_two_finding_run(tmp_path: Path) -> Path:
    """A minimal run: two reciprocal findings and an adjudicator decision merging them.

    Kept local (not imported from test_cli_apply_clusters) because `tests` is not a
    package: CI runs bare `pytest`, which does not put the repo root on sys.path.
    """
    run = tmp_path / "run"
    (run / "30-auditability").mkdir(parents=True)
    (run / "40-synthesis").mkdir()
    (run / ".apd-run.yaml").write_text("run_id: t\ndomain: pbm\n")
    base = {
        "schema_version": 1, "apd_tier": "auditability", "disposition": "gap",
        "severity": "high", "confidence": "high",
        "evidence": [{"artifact": "tech_plan.md", "locator": "§5.2",
                      "excerpt": "no WORM enforcement"}],
    }
    nonrep = dict(base, **{
        "id": "nonrep-62124087", "agent": "non_repudiation", "apd_goal": "non_repudiation",
        "title": "Audit log unsigned no HMAC protection present",
        "summary": "Unsigned audit entries cannot prove non-tampering of records.",
        "detail": "Without HMAC there is no cryptographic proof entries are unmodified.",
        "control_mappings": {"nist_800_53r5": ["AU-9", "AU-10"]},
        "recommendation": {
            "posture": "required", "summary": "Sign every audit entry with HMAC.",
            "detail": "Sign each audit entry with a KMS-derived HMAC at write time.",
        },
        "related_concerns": ["immutability"],
    })
    immut = dict(base, **{
        "id": "immut-e09e4945", "agent": "immutability", "apd_goal": "immutability",
        "title": "Audit log mutable table no WORM enforcement present",
        "summary": "No storage-layer write-once protection prevents record deletion.",
        "detail": "Application-level append-only discipline can be bypassed by any DBA.",
        "control_mappings": {"nist_800_53r5": ["AU-9(2)", "AU-9(3)"]},
        "recommendation": {"posture": "required", "summary": "Migrate to WORM-protected storage.",
                           "detail": "Migrate audit log storage to S3 with Object Lock."},
        "related_concerns": ["non_repudiation"],
    })
    for name, rec in (("non_repudiation", nonrep), ("immutability", immut)):
        (run / "30-auditability" / f"{name}.findings.yaml").write_text(
            yaml.safe_dump({"schema_version": 1, "finding": [rec]}, sort_keys=False))
    decisions = {
        "schema_version": 1, "generated_by": "apd-cluster-adjudicator",
        "decisions": [{
            "group_id": "cluster-cand-0001", "decision": "merge",
            "merged_title": "Audit log is unsigned and stored in a mutable table",
            "merged_summary": "The audit_log lacks both signing and storage-layer immutability.",
            "merged_detail": "Both lenses identified this risk from complementary angles together.",
            "merged_recommendation": {
                "posture": "required",
                "summary": "Implement HMAC signing and migrate to WORM storage.",
                "detail": "Sign entries and migrate to S3 Object Lock compliance mode.",
            },
            "lens_perspectives": {
                "non_repudiation": {"summary": "Unsigned entries cannot prove non-tampering.",
                                    "detail": "No cryptographic proof a record was not modified."},
                "immutability": {"summary": "No write-once protection prevents deletion.",
                                 "detail": "Append-only discipline can be bypassed by a DBA."},
            },
            "chosen_severity": "critical",
            "severity_rationale": "The combination is worse than either lens alone.",
        }],
        "_members": {"cluster-cand-0001": ["nonrep-62124087", "immut-e09e4945"]},
    }
    (run / "40-synthesis" / "cluster-decisions.yaml").write_text(
        yaml.safe_dump(decisions, sort_keys=False))
    return run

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


# --- the deduped findings are checked too, and malformed values never crash the pass ---

DEDUPED = Path("40-synthesis") / "deduped-findings.yaml"


def _example_with_deduped(tmp_path: Path, boundaries: object) -> Path:
    """The example run, with ``trust_boundaries`` set on its first deduped finding."""
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    path = run / DEDUPED
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    extract_records(doc, "finding")[0]["trust_boundaries"] = boundaries
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return run


def _boundary_errors(run: Path) -> list:
    return [v for v in run_cross_file_pass(run).errors if "trust_boundaries" in v.message]


def test_cross_file_pass_rejects_unknown_boundary_on_a_deduped_finding(tmp_path):
    """The risk-intake export reads the deduped findings, so a boundary only they
    name (a merge, the synthesizer fallback) must resolve as well."""
    run = _example_with_deduped(tmp_path, ["tb-deadbeef"])
    errors = _boundary_errors(run)
    assert len(errors) == 1
    assert "tb-deadbeef" in errors[0].message
    assert errors[0].file == run / DEDUPED


def test_cross_file_pass_accepts_known_boundary_on_a_deduped_finding(tmp_path):
    inv = yaml.safe_load((EXAMPLE / "00-context" / "asset-inventory.yaml").read_text("utf-8"))
    run = _example_with_deduped(tmp_path, [inv["trust_boundaries"][0]["boundary_id"]])
    assert _boundary_errors(run) == []


def test_the_example_run_has_no_boundary_errors():
    assert [v for v in run_cross_file_pass(EXAMPLE).errors if "trust_boundaries" in v.message] == []


@pytest.mark.parametrize("bad", [[{}], [[]], [None], [7], [{"boundary_id": "tb-11223344"}]])
@pytest.mark.parametrize("where", ["lens", "deduped"])
def test_cross_file_pass_survives_boundary_values_that_are_not_strings(tmp_path, bad, where):
    """The schema pass reports the malformed value; the cross-file pass, which the
    CLI runs even then, must not crash on it (a set lookup needs a hashable value)."""
    run = _example_with(tmp_path, bad) if where == "lens" else _example_with_deduped(tmp_path, bad)
    assert _boundary_errors(run) == []          # nothing to resolve, and no exception
    if where == "lens":
        assert not run_schema_pass(run).is_clean


@pytest.mark.parametrize("text", ["- just\n- a list\n", "finding: [unclosed", "finding: 7\n", ""])
def test_cross_file_pass_survives_a_malformed_deduped_file(tmp_path, text):
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    (run / DEDUPED).write_text(text, encoding="utf-8")
    assert _boundary_errors(run) == []
