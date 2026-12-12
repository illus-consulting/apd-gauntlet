"""Tests for the read-only ``show-run-config`` command (issue #67).

``show-run-config <run-dir> --json`` prints a run's validated ``.apd-run.yaml`` as one
line of JSON. The workflow runner has no filesystem, so when it is launched with a run
directory it dispatches this command to learn the run's configuration.
"""
from __future__ import annotations

import json
from pathlib import Path

import yaml
from apd_gauntlet import __version__
from apd_gauntlet.cli import main
from click.testing import CliRunner
from jsonschema import Draft202012Validator

REPO = Path(__file__).resolve().parent.parent
CONFIG = {
    "run_id": "run",
    "domains": ["pbm"],
    "framework_version": "1.7.1",
    "code_recon": "auto",
    "crown_jewels": ["claims ledger"],
}


def _run(tmp_path: Path, config: object = CONFIG) -> Path:
    run = tmp_path / "run"
    run.mkdir()
    (run / ".apd-run.yaml").write_text(yaml.safe_dump(config), encoding="utf-8")
    return run


def _invoke(*args: str):  # type: ignore[no-untyped-def]
    return CliRunner().invoke(main, ["show-run-config", *args])


def test_json_is_one_line_with_the_engine_the_directory_and_the_config(tmp_path):
    run = _run(tmp_path)
    r = _invoke(str(run), "--json")
    assert r.exit_code == 0, r.output
    assert r.stdout.count("\n") == 1
    doc = json.loads(r.stdout)
    assert doc == {"engine_version": __version__, "run_dir": str(run), "config": CONFIG}


def test_json_matches_the_receipt_schema(tmp_path):
    schema = json.loads((REPO / "schemas/agent-receipt.schema.json").read_text(encoding="utf-8"))
    r = _invoke(str(_run(tmp_path)), "--json")
    Draft202012Validator(schema["properties"]["run_config"]).validate(json.loads(r.stdout))


def test_a_trailing_slash_is_dropped_from_run_dir(tmp_path):
    run = _run(tmp_path)
    r = _invoke(str(run) + "/", "--json")
    assert json.loads(r.stdout)["run_dir"] == str(run)


def test_text_output_names_the_run_and_its_domains(tmp_path):
    r = _invoke(str(_run(tmp_path)))
    assert r.exit_code == 0, r.output
    assert "run_id: run" in r.stdout and "pbm" in r.stdout and __version__ in r.stdout


def test_a_directory_without_a_config_exits_2_and_names_this_command(tmp_path):
    empty = tmp_path / "run"
    empty.mkdir()
    r = _invoke(str(empty), "--json")
    assert r.exit_code == 2
    assert r.stdout == ""
    assert r.stderr.startswith("show-run-config: No .apd-run.yaml under")
    assert "resume-plan" not in r.stderr


def test_an_unparseable_config_exits_2(tmp_path):
    run = _run(tmp_path)
    (run / ".apd-run.yaml").write_text("run_id: [unclosed", encoding="utf-8")
    r = _invoke(str(run), "--json")
    assert r.exit_code == 2 and r.stdout == ""
    assert r.stderr.startswith("show-run-config: cannot parse")


def test_a_config_that_fails_the_schema_exits_2_and_prints_nothing(tmp_path):
    run = _run(tmp_path, {"run_id": "run", "domains": [], "framework_version": "1.7.1"})
    r = _invoke(str(run), "--json")
    assert r.exit_code == 2 and r.stdout == ""
    assert "fails run-config validation" in r.stderr


def test_a_config_that_is_not_a_mapping_exits_2(tmp_path):
    r = _invoke(str(_run(tmp_path, ["run"])), "--json")
    assert r.exit_code == 2 and r.stdout == ""


def test_a_run_from_another_framework_major_exits_3(tmp_path):
    run = _run(tmp_path, {**CONFIG, "framework_version": "9.0.0"})
    r = _invoke(str(run), "--json")
    assert r.exit_code == 3 and r.stdout == ""
    assert "9.0.0" in r.stderr and r.stderr.startswith("show-run-config:")


def test_resume_plan_messages_still_name_resume_plan(tmp_path):
    empty = tmp_path / "run"
    empty.mkdir()
    r = CliRunner().invoke(main, ["resume-plan", str(empty), "--json"])
    assert r.exit_code == 2 and r.stderr.startswith("resume-plan: No .apd-run.yaml under")


def test_the_command_writes_nothing(tmp_path):
    run = _run(tmp_path)
    before = sorted(p.name for p in run.iterdir())
    _invoke(str(run), "--json")
    assert sorted(p.name for p in run.iterdir()) == before
