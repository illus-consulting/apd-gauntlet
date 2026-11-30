"""Trust boundaries through clustering: candidates carry them, the adjudicator may add them.

cluster-candidates.yaml is the adjudicator's only corpus input, so it carries the
run's boundary list (id, name, crossed asset names) and each member's own
``trust_boundaries``. A merge decision may name ``added_trust_boundaries``;
apply-clusters gives the merged finding the union of its sources' boundaries and the
added ones, and drops (and reports) an added id the asset inventory lacks.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml
from apd_gauntlet.cli import main
from apd_gauntlet.synthesis.apply import apply_clusters
from apd_gauntlet.synthesis.cluster import build_candidates
from click.testing import CliRunner
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

REPO = Path(__file__).resolve().parent.parent
SCHEMA_DIR = REPO / "schemas"
EXAMPLE = REPO / "examples" / "apd-20260601-claim-event-bus" / "expected"
INVENTORY = EXAMPLE / "00-context" / "asset-inventory.yaml"
# Two example findings on different lenses; any two findings will do for a merge.
MEMBERS = ["conf-7aa376c5", "conf-e443de8b"]


def _registry() -> Registry:
    resources = []
    for path in sorted(SCHEMA_DIR.glob("*.schema.json")):
        schema = json.loads(path.read_text())
        if schema.get("$id"):
            resources.append((schema["$id"], Resource.from_contents(schema)))
    return Registry().with_resources(resources)


def _validator(name: str) -> Draft202012Validator:
    return Draft202012Validator(json.loads((SCHEMA_DIR / name).read_text()), registry=_registry())


def _copy_example(tmp_path: Path) -> Path:
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    return run


def _inventory() -> dict:
    return yaml.safe_load(INVENTORY.read_text(encoding="utf-8"))


def _set_boundaries(run: Path, finding_id: str, ids: list[str]) -> None:
    for path in sorted(run.glob("[123]0-*/*.findings.yaml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for rec in doc.get("finding") or []:
            if rec.get("id") == finding_id:
                rec["trust_boundaries"] = ids
                path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
                return
    raise AssertionError(f"{finding_id} not in the example run")


# ---- cluster-candidates -------------------------------------------------------------

def test_candidates_carry_the_boundary_list_with_names_and_crossed_assets(tmp_path):
    run = _copy_example(tmp_path)
    result = CliRunner().invoke(main, ["cluster-candidates", str(run)])
    assert result.exit_code == 0, result.output
    doc = yaml.safe_load((run / "40-synthesis" / "cluster-candidates.yaml").read_text())
    inv = _inventory()
    names = {a["asset_id"]: a["name"] for a in inv["assets"]}
    expected = [
        {"boundary_id": b["boundary_id"], "name": b["name"],
         "crosses": [names[x] for x in b["crosses"]]}
        for b in inv["trust_boundaries"]
    ]
    assert doc["trust_boundaries"] == expected
    assert list(_validator("cluster-candidates.schema.json").iter_errors(doc)) == []


def test_every_member_carries_its_own_boundaries(tmp_path):
    run = _copy_example(tmp_path)
    tb = _inventory()["trust_boundaries"][0]["boundary_id"]
    _set_boundaries(run, MEMBERS[0], [tb])
    groups = build_candidates(run).groups
    members = [m for g in groups for m in g["members"]]
    assert members, "the example run should produce candidate groups"
    assert all(isinstance(m["trust_boundaries"], list) for m in members)
    assert all(m["trust_boundaries"] == [tb] for m in members if m["id"] == MEMBERS[0])


def test_candidates_without_an_inventory_have_an_empty_boundary_list(tmp_path):
    run = _copy_example(tmp_path)
    (run / "00-context" / "asset-inventory.yaml").unlink()
    CliRunner().invoke(main, ["cluster-candidates", str(run)])
    doc = yaml.safe_load((run / "40-synthesis" / "cluster-candidates.yaml").read_text())
    assert doc["trust_boundaries"] == []
    assert list(_validator("cluster-candidates.schema.json").iter_errors(doc)) == []


def test_candidates_schema_rejects_a_malformed_boundary_entry():
    doc = {"schema_version": 1, "generated_by": "apd-gauntlet", "groups": [],
           "trust_boundaries": [{"boundary_id": "external_to_ingress", "name": "x", "crosses": []}]}
    assert list(_validator("cluster-candidates.schema.json").iter_errors(doc))


# ---- cluster-decisions schema --------------------------------------------------------

def _decisions(added: list[str] | None = None) -> dict:
    decision = {
        "group_id": "cluster-cand-0001", "decision": "merge",
        "merged_title": "Claim events and service calls cross boundaries unprotected",
        "merged_summary": "PHI on the event bus and service tokens are both exposed in transit.",
        "merged_detail": "Both concern data crossing internal boundaries without protection.",
        "merged_recommendation": {"posture": "required",
                                  "summary": "Protect payloads and service identity end to end."},
    }
    if added is not None:
        decision["added_trust_boundaries"] = added
    return {"schema_version": 1, "generated_by": "apd-cluster-adjudicator",
            "decisions": [decision], "_members": {"cluster-cand-0001": list(MEMBERS)}}


def test_decisions_schema_accepts_added_boundaries():
    doc = _decisions(["tb-11223344"])
    assert list(_validator("cluster-decisions.schema.json").iter_errors(doc)) == []


@pytest.mark.parametrize(
    "bad", [["external_to_ingress"], ["tb-1122"], ["tb-11223344", "tb-11223344"]]
)
def test_decisions_schema_rejects_malformed_added_boundaries(bad):
    assert list(_validator("cluster-decisions.schema.json").iter_errors(_decisions(bad)))


# ---- apply-clusters -------------------------------------------------------------------

def _merged(run: Path, added: list[str] | None):
    (run / "40-synthesis" / "cluster-decisions.yaml").write_text(
        yaml.safe_dump(_decisions(added), sort_keys=False), encoding="utf-8")
    result = apply_clusters(run)
    merged = [f for f in result.findings if f.get("agent") == "synthesizer"]
    assert len(merged) == 1
    return merged[0], result


def test_added_boundaries_join_the_union_of_the_sources(tmp_path):
    run = _copy_example(tmp_path)
    tbs = [b["boundary_id"] for b in _inventory()["trust_boundaries"]]
    _set_boundaries(run, MEMBERS[0], [tbs[1]])
    merged, _ = _merged(run, [tbs[0], tbs[1]])
    assert merged["trust_boundaries"] == sorted({tbs[0], tbs[1]})


def test_an_added_boundary_the_inventory_lacks_is_dropped_and_reported(tmp_path):
    run = _copy_example(tmp_path)
    tb = _inventory()["trust_boundaries"][0]["boundary_id"]
    merged, result = _merged(run, [tb, "tb-deadbeef"])
    assert merged["trust_boundaries"] == [tb]
    reported = [r for r in result.rejected if "tb-deadbeef" in r["reason"]]
    assert len(reported) == 1 and reported[0]["category"] == "failed_validation"


def test_no_added_boundaries_keeps_the_sources_union(tmp_path):
    run = _copy_example(tmp_path)
    merged, result = _merged(run, None)
    assert "trust_boundaries" not in merged
    assert not [r for r in result.rejected if "trust boundary" in r["reason"]]


# ---- prompts --------------------------------------------------------------------------

SPECIALISTS = ["confidentiality", "integrity", "availability", "distributed", "resilient",
               "ephemeral", "authenticity", "non-repudiation", "immutability"]


def _section(text: str, heading: str) -> str:
    start = text.index(heading)
    nxt = text.find("\n## ", start + len(heading))
    return text[start: nxt if nxt != -1 else len(text)]


@pytest.mark.parametrize("lens", SPECIALISTS)
def test_every_specialist_reads_the_asset_inventory(lens):
    body = (REPO / ".claude" / "agents" / f"apd-{lens}.md").read_text(encoding="utf-8")
    assert "00-context/asset-inventory.yaml" in _section(body, "## Inputs")


def test_evidence_discipline_says_how_to_place_a_finding_on_a_boundary():
    skill = REPO / ".claude" / "skills" / "apd-evidence-discipline" / "SKILL.md"
    body = skill.read_text(encoding="utf-8")
    section = _section(body, "## Placing a finding on trust boundaries")
    for needle in ("00-context/asset-inventory.yaml", "trust_boundaries", "boundary_id", "crosses"):
        assert needle in section, needle


def test_adjudicator_prompt_names_the_schema_field_it_may_write():
    body = (REPO / ".claude" / "agents" / "apd-cluster-adjudicator.md").read_text(encoding="utf-8")
    schema = json.loads((SCHEMA_DIR / "cluster-decisions.schema.json").read_text())
    field = "added_trust_boundaries"
    assert field in schema["properties"]["decisions"]["items"]["properties"]
    assert field in body and "trust_boundaries" in _section(body, "## Job")
