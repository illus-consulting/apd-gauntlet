"""Issue #70: the nine lens specialists are told to add records to their output
file as they go, which only Edit can do; with Write alone they rewrite the whole
file to change one line."""
from __future__ import annotations

import pathlib
import re

import pytest

AGENTS_DIR = pathlib.Path(__file__).resolve().parent.parent / ".claude" / "agents"
LENSES = [
    "confidentiality", "integrity", "availability",
    "distributed", "ephemeral", "resilient",
    "immutability", "authenticity", "non-repudiation",
]


def _tools(text: str) -> list[str]:
    match = re.search(r"^tools:\s*(.+)$", text, flags=re.MULTILINE)
    assert match, "no single-line tools: entry in the frontmatter"
    return [t.strip() for t in match.group(1).split(",")]


@pytest.mark.parametrize("lens", LENSES)
def test_lens_agent_lists_edit(lens: str) -> None:
    text = (AGENTS_DIR / f"apd-{lens}.md").read_text(encoding="utf-8")
    assert _tools(text) == ["Read", "Glob", "Grep", "Write", "Edit"]


@pytest.mark.parametrize("lens", LENSES)
def test_lens_agent_is_told_how_to_use_edit(lens: str) -> None:
    text = " ".join((AGENTS_DIR / f"apd-{lens}.md").read_text(encoding="utf-8").split())
    assert ("Create each output file with `Write`, then add or correct records with "
            "`Edit`") in text
    assert "Use `Edit` only on your own output files" in text
