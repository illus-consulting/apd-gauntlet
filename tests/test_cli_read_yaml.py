"""Issue #69: one supported way for an agent to read a YAML file.

`apd-gauntlet read-yaml FILE [--path P]` prints the document, or the value at a
dotted path, as JSON. Agents that can run Bash used `python3 -c "import yaml ..."`,
which fails wherever the system Python has no PyYAML (a pipx install keeps it in the
tool's own environment)."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from apd_gauntlet.cli import main
from click.testing import CliRunner

REPO = Path(__file__).resolve().parent.parent
DOC = """\
schema_version: 1
made: 2026-06-01
finding:
  - id: conf-0000aaaa
    severity: high
    tags: [a, b]
  - id: integ-0000bbbb
    severity: low
empty: null
"""


def _file(tmp_path: Path, text: str = DOC) -> Path:
    path = tmp_path / "doc.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def _read(*args: str):  # type: ignore[no-untyped-def]
    return CliRunner().invoke(main, ["read-yaml", *args])


def test_whole_document_as_json(tmp_path):
    r = _read(str(_file(tmp_path)))
    assert r.exit_code == 0, r.output
    doc = json.loads(r.stdout)
    assert doc["finding"][1] == {"id": "integ-0000bbbb", "severity": "low"}
    assert doc["made"] == "2026-06-01"          # a YAML date becomes its text
    assert doc["empty"] is None


@pytest.mark.parametrize("path, expected", [
    ("schema_version", 1),
    ("finding.0.id", "conf-0000aaaa"),
    ("finding.0.tags", ["a", "b"]),
    ("finding.1", {"id": "integ-0000bbbb", "severity": "low"}),
    ("finding.-1.severity", "low"),
    ("empty", None),
])
def test_dotted_path_selects_a_value(tmp_path, path, expected):
    r = _read(str(_file(tmp_path)), "--path", path)
    assert r.exit_code == 0, r.output
    assert json.loads(r.stdout) == expected


def test_keys_lists_a_mapping_and_counts_a_list(tmp_path):
    r = _read(str(_file(tmp_path)), "--keys")
    assert json.loads(r.stdout) == ["schema_version", "made", "finding", "empty"]
    r = _read(str(_file(tmp_path)), "--path", "finding", "--keys")
    assert json.loads(r.stdout) == {"length": 2}
    r = _read(str(_file(tmp_path)), "--path", "schema_version", "--keys")
    assert r.exit_code == 1 and "neither a mapping nor a list" in r.stderr


@pytest.mark.parametrize("path, said", [
    ("finding.7.id", "finding has 2 items"),
    ("finding.x", "finding is a list"),
    ("nope", "no key 'nope'"),
    ("finding.0.id.deeper", "finding.0.id is a string"),
])
def test_a_path_that_does_not_resolve_exits_1_and_says_where_it_stopped(tmp_path, path, said):
    r = _read(str(_file(tmp_path)), "--path", path)
    assert r.exit_code == 1 and r.stdout == ""
    assert said in r.stderr, r.stderr


def test_invalid_yaml_exits_2(tmp_path):
    r = _read(str(_file(tmp_path, "a: [unclosed")))
    assert r.exit_code == 2 and r.stdout == "" and "cannot parse" in r.stderr


def test_a_missing_file_exits_2(tmp_path):
    r = _read(str(tmp_path / "absent.yaml"))
    assert r.exit_code == 2 and r.stdout == ""


def test_yaml_is_loaded_safely(tmp_path):
    r = _read(str(_file(tmp_path, "x: !!python/object/apply:os.system ['true']\n")))
    assert r.exit_code == 2 and "cannot parse" in r.stderr


# --- the agents and the CLI-step workers are told about it ---

AGENTS = REPO / ".claude" / "agents"
RUNNER = REPO / ".claude" / "workflows" / "apd-gauntlet.js"


def _tools(text: str) -> str:
    return re.search(r"^tools:(.*?)(?=^\w[\w-]*:|^---)", text, re.DOTALL | re.MULTILINE).group(1)


def test_every_agent_that_can_run_bash_names_the_supported_way_to_read_yaml():
    # apd-cli-runner also has Bash, but it runs the one command it is handed and no
    # other (the last test below), so it never reads a file.
    with_bash = [p for p in sorted(AGENTS.glob("apd-*.md"))
                 if re.search(r"\bBash\b", _tools(p.read_text(encoding="utf-8")))
                 and p.name != "apd-cli-runner.md"]
    assert len(with_bash) >= 4, [p.name for p in with_bash]
    for path in with_bash:
        text = " ".join(path.read_text(encoding="utf-8").split())
        assert "apd-gauntlet read-yaml" in text, path.name
        assert "python3 -c" in text and "PyYAML" in text, path.name   # what not to do, and why


def test_cli_step_prompts_tell_the_worker_to_run_nothing_else():
    # On the 2.0 line the worker's standing instructions are the apd-cli-runner agent,
    # not the prompt: every CLI step is dispatched to it, and it may run only the
    # apd-gauntlet command it is handed.
    text = RUNNER.read_text(encoding="utf-8")
    body = text[text.index("function pyStep("):text.index("function llmStep(")]
    assert "agentType: 'apd-cli-runner'" in body
    runner_agent = " ".join((AGENTS / "apd-cli-runner.md").read_text(encoding="utf-8").split())
    assert "Never run any other command" in runner_agent
    assert "Every command you run must begin with `apd-gauntlet`" in runner_agent


# --- keys that JSON cannot carry as they are ---

KEYED = """\
2026-06-01: ready
7: seven
true: yes-key
nested:
  2026-06-02: {inner: 1}
"""


def test_keys_that_are_not_strings_become_their_json_form(tmp_path):
    r = _read(str(_file(tmp_path, KEYED)))
    assert r.exit_code == 0, r.output
    assert json.loads(r.stdout) == {
        "2026-06-01": "ready", "7": "seven", "true": "yes-key",
        "nested": {"2026-06-02": {"inner": 1}},
    }


@pytest.mark.parametrize("path, expected", [
    ("2026-06-01", "ready"), ("7", "seven"), ("true", "yes-key"),
    ("nested.2026-06-02.inner", 1),
])
def test_a_path_reaches_a_key_that_is_not_a_string(tmp_path, path, expected):
    r = _read(str(_file(tmp_path, KEYED)), "--path", path)
    assert r.exit_code == 0, r.stderr
    assert json.loads(r.stdout) == expected


def test_keys_lists_the_json_form_of_each_key(tmp_path):
    r = _read(str(_file(tmp_path, KEYED)), "--keys")
    assert json.loads(r.stdout) == ["2026-06-01", "7", "true", "nested"]


def test_two_keys_with_one_json_form_are_refused(tmp_path):
    r = _read(str(_file(tmp_path, "2026-06-01: a date\n'2026-06-01': a string\n")))
    assert r.exit_code == 2 and r.stdout == ""
    assert "2026-06-01" in r.stderr and "same JSON key" in r.stderr
