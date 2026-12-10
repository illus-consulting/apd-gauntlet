"""Issue #66: the workflow and the apd-report-auditor definition must describe the
same output, and the auditor must be told which run to audit."""
from __future__ import annotations

import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
RUNNER = (REPO / ".claude" / "workflows" / "apd-gauntlet.js").read_text(encoding="utf-8")
AUDITOR = (REPO / ".claude" / "agents" / "apd-report-auditor.md").read_text(encoding="utf-8")

CRITIQUE_LINE = ("{kind: misleading-severity|material-omission|invented-content, "
                 "section: <N>, fix: <one line>}")


def _auditor_prompt() -> str:
    match = re.search(r"const auditorPrompt =([\s\S]*?);\n", RUNNER)
    assert match, "auditorPrompt not found in the workflow"
    return match.group(1)


def _gate_pattern() -> str:
    match = re.search(r"/(GATE:[^/]+)/i\.test\(auditor\)", RUNNER)
    assert match, "the workflow's GATE test not found"
    return match.group(1)


def test_auditor_prompt_states_the_run_directory() -> None:
    prompt = _auditor_prompt()
    assert "'The run directory is ' + runDir" in prompt
    assert "runDir + '/40-synthesis/report-audit.yaml'" in prompt


def test_auditor_is_dispatched_without_a_schema() -> None:
    match = re.search(r"await agent\(auditorPrompt,\s*\{([\s\S]*?)\}\);", RUNNER)
    assert match, "auditor dispatch not found"
    assert "schema" not in match.group(1)


def test_definition_ends_with_the_gate_line_the_workflow_parses() -> None:
    lines = [line.strip() for line in AUDITOR.splitlines()]
    assert "GATE: pass" in lines and "GATE: fail" in lines
    gate = _gate_pattern()
    assert re.search(gate, "GATE: pass", flags=re.IGNORECASE)
    assert not re.search(gate, "GATE: fail", flags=re.IGNORECASE)
    assert 'End your message with the literal "GATE: pass" or "GATE: fail".' in _auditor_prompt()


def test_definition_and_prompt_give_the_same_critique_format() -> None:
    assert CRITIQUE_LINE in _auditor_prompt()
    assert CRITIQUE_LINE in AUDITOR
    assert "at most 8 lines" in _auditor_prompt()
    assert "At most 8 critique lines" in AUDITOR


def test_definition_no_longer_asks_for_a_receipt() -> None:
    assert "agent-receipt.schema.json" not in AUDITOR
    assert "receipt, not prose" not in AUDITOR
    assert "## Final message (critique and gate)" in AUDITOR
