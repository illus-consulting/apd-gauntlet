"""Issue #67: the docs must describe a launch that works, and say what keeps a run alive."""
from __future__ import annotations

import pathlib

REPO = pathlib.Path(__file__).resolve().parent.parent


def _read(rel: str) -> str:
    return (REPO / rel).read_text(encoding="utf-8")


def test_operator_guide_states_the_args_contract() -> None:
    text = _read("docs/running-the-gauntlet.md")
    step2 = text.split("## Step 2: Run the gauntlet")[1].split("\n## ")[0]
    assert "> Run the apd-gauntlet workflow on runs/" in step2
    # What the prompt becomes, and the other accepted form.
    assert "show-run-config" in step2 and "`.apd-run.yaml`" in step2 and "`args`" in step2
    assert "apd-gauntlet show-run-config <run-dir> [--json]" in text


def test_guides_say_the_launching_session_must_stay_open() -> None:
    for rel in ("docs/running-the-gauntlet.md", "docs/QUICKSTART.md", "docs/architecture.md",
                "README.md"):
        text = " ".join(_read(rel).split())
        assert "session open" in text, rel
        # Claude Code reports every workflow launch as "in background", so the guides must
        # not tell operators to avoid a background launch.
        for banned in ("in the background or headlessly", "(`run_in_background`) or headless",
                       "driven in the background"):
            assert banned not in text, f"{rel}: {banned}"


def test_operator_guide_explains_the_launched_in_background_message() -> None:
    text = " ".join(_read("docs/running-the-gauntlet.md").split())
    assert "Workflow launched in background" in text
