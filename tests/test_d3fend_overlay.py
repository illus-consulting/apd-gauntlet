"""Tests for D3FEND defensive overlay computation (Task C-12).

Validates the pure data transformation that, given bottleneck edges plus
findings (for ATT&CK technique extraction) plus capabilities (for existing
D3FEND backing), produces the ``bottleneck_overlays[]`` array conforming
to ``defense-graph.schema.json``.
"""
from __future__ import annotations

from apd_gauntlet.attack_path.d3fend_overlay import (
    build_overlays,
    lookup_d3fend_counters,
)
from apd_gauntlet.attack_path.graph import Edge, Graph, Node

# NOTE: D3FEND data shape matches tools/apd_gauntlet/data/d3fend.json —
# top-level key is "entries", inner field is "d3fend_id" (NOT
# "techniques"/"id" as the original plan skeleton suggested).
D3FEND_DATA = {
    "entries": [
        {
            "d3fend_id": "D3-NTSA",
            "name": "Network Traffic Signature Analysis",
            "counters_attack": ["T1078", "T1190"],
        },
        {
            "d3fend_id": "D3-IBCA",
            "name": "Inbound Session Volume Analysis",
            "counters_attack": ["T1078"],
        },
        {
            "d3fend_id": "D3-MFA",
            "name": "Multi-factor Authentication",
            "counters_attack": ["T1078", "T1110"],
        },
    ]
}
# Note: all three D3FEND IDs and their counters_attack mappings are fabricated
# for unit-test purposes only and do not match the real bundled d3fend.json.


# ---------------------------------------------------------------------------
# lookup_d3fend_counters unit tests
# ---------------------------------------------------------------------------

def test_lookup_d3fend_counters_returns_only_techniques_that_counter_input() -> None:
    counters = lookup_d3fend_counters(["T1078"], D3FEND_DATA)
    ids = {c["d3fend_id"] for c in counters}
    assert ids == {"D3-NTSA", "D3-IBCA", "D3-MFA"}


def test_lookup_d3fend_counters_filters_by_intersection() -> None:
    counters = lookup_d3fend_counters(["T1190"], D3FEND_DATA)
    ids = {c["d3fend_id"] for c in counters}
    assert ids == {"D3-NTSA"}


def test_lookup_d3fend_counters_handles_empty() -> None:
    assert lookup_d3fend_counters([], D3FEND_DATA) == []


# ---------------------------------------------------------------------------
# build_overlays integration tests
# ---------------------------------------------------------------------------

def _bottleneck_graph() -> tuple[Graph, str]:
    """Build a minimal graph with one ``compromisable_via_finding`` edge.

    Returns the graph and the edge_id of the finding-edge so each test can
    construct ``bottleneck_edges`` against it.
    """
    g = Graph()
    atk = Node(
        "atk-aaaaaaaa", "attacker_position", "external",
        {"source": "domain_default"}, "high",
    )
    jwl = Node(
        "jewel-aaaaaaaa", "crown_jewel", "phi-store",
        {"source": "domain_default"}, "high",
    )
    g.add_node(atk)
    g.add_node(jwl)
    g.add_edge(Edge(
        "edge-aaaaaaaa", "compromisable_via_finding",
        "atk-aaaaaaaa", "jewel-aaaaaaaa",
        {"source": "finding"}, "high", 1,
        finding_id="finding-deadbeef",
    ))
    return g, "edge-aaaaaaaa"


def test_build_overlays_extracts_attack_techniques_from_compromisable_edges() -> None:
    """A finding-edge with two ATT&CK techniques produces an overlay whose
    ``exposed_attack_techniques`` is the sorted union of those techniques.
    """
    g, edge_id = _bottleneck_graph()
    findings_by_id = {
        "finding-deadbeef": {
            "id": "finding-deadbeef",
            "control_mappings": {
                "mitre_attack": [
                    {"technique": "T1078"},
                    {"technique": "T1110"},
                ],
            },
        },
    }
    bottleneck_edges = {edge_id: ["path-aaaaaaaa", "path-bbbbbbbb"]}

    overlays = build_overlays(
        paths=[],
        bottleneck_edges=bottleneck_edges,
        graph=g,
        findings_by_id=findings_by_id,
        capabilities=[],
        d3fend_data=D3FEND_DATA,
    )

    assert len(overlays) == 1
    overlay = overlays[0]
    assert overlay["edge_id"] == edge_id
    assert overlay["paths_traversing"] == 2
    assert overlay["exposed_attack_techniques"] == ["T1078", "T1110"]


def test_build_overlays_marks_existing_capability_backing() -> None:
    """A capability whose D3FEND mapping intersects the candidate list moves
    that D3FEND id from ``net_new_d3fend`` to ``existing_capability_backing``.
    """
    g, edge_id = _bottleneck_graph()
    findings_by_id = {
        "finding-deadbeef": {
            "id": "finding-deadbeef",
            "control_mappings": {
                "mitre_attack": [{"technique": "T1078"}],
            },
        },
    }
    capabilities = [
        {
            "id": "conf-cap-12345678",
            "control_mappings": {
                "d3fend": [
                    {
                        "technique": "D3-MFA",
                        "counters_attack": ["T1078"],
                        "rationale": "MFA blocks valid-account abuse",
                    },
                ],
            },
        },
    ]
    bottleneck_edges = {edge_id: ["path-aaaaaaaa", "path-bbbbbbbb"]}

    overlays = build_overlays(
        paths=[],
        bottleneck_edges=bottleneck_edges,
        graph=g,
        findings_by_id=findings_by_id,
        capabilities=capabilities,
        d3fend_data=D3FEND_DATA,
    )

    assert len(overlays) == 1
    overlay = overlays[0]
    assert {"d3fend_id": "D3-MFA", "capability_ids": ["conf-cap-12345678"]} \
        in overlay["existing_capability_backing"]
    assert "D3-MFA" not in overlay["net_new_d3fend"]


def test_build_overlays_net_new_d3fend_excludes_already_backed() -> None:
    """Bottleneck exposes T1078; all three D3FEND techniques counter T1078;
    one capability provides D3-MFA → ``net_new == [D3-IBCA, D3-NTSA]`` (sorted).
    """
    g, edge_id = _bottleneck_graph()
    findings_by_id = {
        "finding-deadbeef": {
            "id": "finding-deadbeef",
            "control_mappings": {
                "mitre_attack": [{"technique": "T1078"}],
            },
        },
    }
    capabilities = [
        {
            "id": "conf-cap-12345678",
            "control_mappings": {
                "d3fend": [
                    {
                        "technique": "D3-MFA",
                        "counters_attack": ["T1078"],
                        "rationale": "MFA blocks valid-account abuse",
                    },
                ],
            },
        },
    ]
    bottleneck_edges = {edge_id: ["path-aaaaaaaa", "path-bbbbbbbb"]}

    overlays = build_overlays(
        paths=[],
        bottleneck_edges=bottleneck_edges,
        graph=g,
        findings_by_id=findings_by_id,
        capabilities=capabilities,
        d3fend_data=D3FEND_DATA,
    )

    assert len(overlays) == 1
    overlay = overlays[0]
    assert overlay["net_new_d3fend"] == ["D3-IBCA", "D3-NTSA"]
    backing_ids = {b["d3fend_id"] for b in overlay["existing_capability_backing"]}
    assert backing_ids == {"D3-MFA"}


# ---------------------------------------------------------------------------
# Issue #64: techniques with no direct D3FEND counter are recorded, not dropped
# ---------------------------------------------------------------------------

# D3FEND maps T1565 only at sub-technique level; T1078 directly; T9999 not at all.
D3FEND_SUB_ONLY = {
    "entries": [
        {"d3fend_id": "D3-FE", "name": "File Encryption",
         "counters_attack": ["T1565.001", "T1565.002"]},
        {"d3fend_id": "D3-MAN", "name": "Message Authentication",
         "counters_attack": ["T1565.003", "T15650"]},
        {"d3fend_id": "D3-MFA", "name": "Multi-factor Authentication",
         "counters_attack": ["T1078"]},
    ]
}


def _overlay_for(techniques: list[str], capabilities: list[dict] | None = None) -> dict:
    g, edge_id = _bottleneck_graph()
    findings_by_id = {
        "finding-deadbeef": {
            "id": "finding-deadbeef",
            "control_mappings": {"mitre_attack": [{"technique": t} for t in techniques]},
        },
    }
    overlays = build_overlays(
        paths=[], bottleneck_edges={edge_id: ["path-aaaaaaaa", "path-bbbbbbbb"]}, graph=g,
        findings_by_id=findings_by_id, capabilities=capabilities or [],
        d3fend_data=D3FEND_SUB_ONLY,
    )
    assert len(overlays) == 1
    return overlays[0]


def test_parent_technique_mapped_only_at_sub_technique_level_is_recorded() -> None:
    overlay = _overlay_for(["T1565"])
    assert overlay["candidate_d3fend"] == []
    assert overlay["unmapped_attack_techniques"] == [
        {"technique": "T1565",
         "mapped_sub_techniques": ["T1565.001", "T1565.002", "T1565.003"]},
    ]


def test_technique_with_no_mapping_at_any_level_has_empty_sub_techniques() -> None:
    overlay = _overlay_for(["T9999"])
    assert overlay["unmapped_attack_techniques"] == [
        {"technique": "T9999", "mapped_sub_techniques": []},
    ]


def test_only_the_unmapped_techniques_are_listed() -> None:
    overlay = _overlay_for(["T1078", "T1565"])
    assert [c["d3fend_id"] for c in overlay["candidate_d3fend"]] == ["D3-MFA"]
    assert [u["technique"] for u in overlay["unmapped_attack_techniques"]] == ["T1565"]


def test_fully_mapped_overlay_has_an_empty_unmapped_list() -> None:
    assert _overlay_for(["T1078"])["unmapped_attack_techniques"] == []


def test_sub_technique_lookup_stays_exact() -> None:
    """Sub-technique counters are never inherited by the parent (never-invent rule):
    no D3FEND id appears unless d3fend maps it to one of the overlay's own techniques."""
    for techniques in (["T1565"], ["T1078", "T1565"], ["T1565.001"], ["T9999"]):
        overlay = _overlay_for(techniques)
        allowed = {
            e["d3fend_id"] for e in D3FEND_SUB_ONLY["entries"]
            if set(e["counters_attack"]) & set(overlay["exposed_attack_techniques"])
        }
        shown = ({c["d3fend_id"] for c in overlay["candidate_d3fend"]}
                 | {b["d3fend_id"] for b in overlay["existing_capability_backing"]}
                 | set(overlay["net_new_d3fend"]))
        assert shown <= allowed, (techniques, shown - allowed)


def _overlay_for_mappings(mappings: list[dict]) -> dict:
    g, edge_id = _bottleneck_graph()
    findings_by_id = {
        "finding-deadbeef": {
            "id": "finding-deadbeef", "control_mappings": {"mitre_attack": mappings},
        },
    }
    (overlay,) = build_overlays(
        paths=[], bottleneck_edges={edge_id: ["path-aaaaaaaa"]}, graph=g,
        findings_by_id=findings_by_id, capabilities=[], d3fend_data=D3FEND_SUB_ONLY,
    )
    return overlay


def test_a_cited_sub_technique_is_looked_up_and_is_not_reported_as_a_gap() -> None:
    """finding.schema.json carries the parent in `technique` and the specific id in
    `sub_technique`. Looking up the parent alone told the user to cite the
    sub-technique the finding already cites."""
    overlay = _overlay_for_mappings([{"technique": "T1565", "sub_technique": "T1565.001"}])
    assert overlay["exposed_attack_techniques"] == ["T1565", "T1565.001"]
    assert [(c["d3fend_id"], c["counters"]) for c in overlay["candidate_d3fend"]] == [
        ("D3-FE", ["T1565.001"])]
    assert overlay["unmapped_attack_techniques"] == []


def test_a_sub_technique_whose_parent_has_a_counter_is_not_a_gap() -> None:
    overlay = _overlay_for_mappings([{"technique": "T1078", "sub_technique": "T1078.004"}])
    assert [c["d3fend_id"] for c in overlay["candidate_d3fend"]] == ["D3-MFA"]
    assert overlay["unmapped_attack_techniques"] == []


def test_a_cited_sub_technique_with_no_counter_at_either_level_is_a_gap() -> None:
    overlay = _overlay_for_mappings([{"technique": "T1565", "sub_technique": "T1565.004"}])
    assert overlay["candidate_d3fend"] == []
    assert overlay["unmapped_attack_techniques"] == [
        {"technique": "T1565",
         "mapped_sub_techniques": ["T1565.001", "T1565.002", "T1565.003"]},
        {"technique": "T1565.004", "mapped_sub_techniques": []},
    ]


def test_an_explicit_null_sub_technique_is_the_parent_alone() -> None:
    overlay = _overlay_for_mappings([{"technique": "T1565", "sub_technique": None}])
    assert overlay["exposed_attack_techniques"] == ["T1565"]
    assert [u["technique"] for u in overlay["unmapped_attack_techniques"]] == ["T1565"]


def test_one_covered_sub_technique_does_not_hide_another_parents_gap() -> None:
    overlay = _overlay_for_mappings([
        {"technique": "T1565", "sub_technique": "T1565.001"}, {"technique": "T9999"}])
    assert [u["technique"] for u in overlay["unmapped_attack_techniques"]] == ["T9999"]


def test_overlay_with_unmapped_techniques_validates_against_both_schema_copies() -> None:
    import json
    import pathlib

    from apd_gauntlet.validate import build_registry
    from jsonschema import Draft202012Validator

    repo = pathlib.Path(__file__).resolve().parent.parent
    doc = {
        "schema_version": 1, "generated_by": "attack_path_analyzer",
        "bottleneck_overlays": [_overlay_for(["T1078", "T1565"])],
        "summary": {"bottleneck_edge_count": 1, "total_candidate_d3fend": 1,
                    "total_net_new_d3fend": 1},
    }
    bad = json.loads(json.dumps(doc))
    bad["bottleneck_overlays"][0]["unmapped_attack_techniques"][0]["surprise"] = True
    for rel in ("schemas", "tools/apd_gauntlet/data/schemas"):
        schema = json.loads((repo / rel / "defense-graph.schema.json").read_text())
        validator = Draft202012Validator(schema, registry=build_registry())
        assert [e.message for e in validator.iter_errors(doc)] == []
        assert list(validator.iter_errors(bad)), f"{rel}: unknown key accepted"


def test_bundled_d3fend_data_maps_t1565_only_at_sub_technique_level() -> None:
    """The example from issue #64, against the D3FEND data the package ships."""
    from apd_gauntlet.attack_path.d3fend_overlay import (
        load_d3fend_data,
        unmapped_attack_techniques,
    )

    data = load_d3fend_data()
    candidates = lookup_d3fend_counters(["T1565"], data)
    if candidates:  # a later D3FEND release may map the parent directly
        return
    (entry,) = unmapped_attack_techniques(["T1565"], candidates, data)
    assert entry["technique"] == "T1565"
    assert entry["mapped_sub_techniques"], "expected sub-technique mappings for T1565"
    assert all(t.startswith("T1565.") for t in entry["mapped_sub_techniques"])
