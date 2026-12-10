"""Static-text checks for two notices on the Attack paths screen (no JS test runner
in this repo — assert source invariants, as the other *_jsx tests do)."""
from __future__ import annotations

import pathlib

REPO = pathlib.Path(__file__).resolve().parents[3]
SRC = (REPO / "report-template" / "screens" / "AttackPaths.jsx").read_text(encoding="utf-8")


def test_truncation_notice_is_guarded_and_says_counts_are_lower_bounds() -> None:
    """Issue #71."""
    assert "ap.summary.truncated_pairs > 0" in SRC
    assert "Path counts and bottleneck rankings are lower bounds." in SRC
    assert "ap.summary.max_paths_per_pair" in SRC


def test_overlay_card_explains_techniques_with_no_direct_d3fend_mapping() -> None:
    """Issue #64."""
    assert "o.unmapped_attack_techniques" in SRC
    assert "only at sub-technique level" in SRC
    assert "Cite a sub-technique to get candidate defenses." in SRC
    assert "has no D3FEND mapping at any level" in SRC
