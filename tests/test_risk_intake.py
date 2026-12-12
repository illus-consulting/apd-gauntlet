"""``export-risk-intake`` writes a neutral, deterministic summary of a finished
run for a risk-assessment tool to import: boundaries, findings with their
framework identifiers, capabilities and evidence pointers."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml
from apd_gauntlet import __version__
from apd_gauntlet.cli import main
from apd_gauntlet.risk_intake import INTAKE_SCHEMA, RiskIntakeError, build_risk_intake
from click.testing import CliRunner

REPO = Path(__file__).resolve().parent.parent
EXAMPLE = REPO / "examples" / "apd-20260601-claim-event-bus" / "expected"


def _yaml(rel: str, root: Path = EXAMPLE):
    return yaml.safe_load((root / rel).read_text(encoding="utf-8"))


@pytest.fixture()
def intake() -> dict:
    return build_risk_intake(EXAMPLE)


def test_header(intake):
    assert intake["schema"] == INTAKE_SCHEMA == "apd-gauntlet-risk-intake/1"
    assert intake["generated_by"] == {"tool": "apd-gauntlet", "version": __version__}
    assert intake["run"]["run_id"] == "apd-20260601-claim-event-bus"
    assert intake["run"]["domains"] == ["pbm"]
    assert intake["run"]["framework_version"] == "1.4.0"


def test_boundaries_name_the_assets_they_cross(intake):
    inv = _yaml("00-context/asset-inventory.yaml")
    expected = [b["boundary_id"] for b in inv["trust_boundaries"]]
    assert [b["boundary_id"] for b in intake["boundaries"]] == expected
    first = intake["boundaries"][0]
    assert first["name"] == "external_to_ingress"
    assert {a["name"] for a in first["crosses"]} >= {"claim-ingress-api"}
    assert all({"asset_id", "name", "asset_type"} <= set(a) for a in first["crosses"])


def test_findings_come_from_the_deduped_set_with_origin(intake):
    deduped = _yaml("40-synthesis/deduped-findings.yaml")["finding"]
    specialist = [f for f in intake["findings"] if f["origin"] == "specialist"]
    assert [f["id"] for f in specialist] == [f["id"] for f in deduped]
    origins = {f["origin"] for f in intake["findings"]}
    assert origins == {"specialist", "attack_path", "threat_model"}
    f = next(f for f in intake["findings"] if f["id"] == "conf-7aa376c5")
    assert (f["apd_goal"], f["severity"], f["disposition"]) == ("confidentiality", "high", "gap")
    assert f["framework_ids"]["mitre_attack"] == ["T1530"]
    assert f["framework_ids"]["nist_800_53r5"] == ["SC-8(1)", "SC-13", "SC-28(1)"]
    assert f["evidence"][0] == {
        "artifact": "tech_plan.md",
        "locator": "§4.2 paragraph 3",
        "excerpt": "All Kafka topics use AES-256 at-rest encryption via broker-managed keys",
    }
    assert f["recommendation"]["posture"] == "required"
    assert f["trust_boundaries"] == []


def test_sub_technique_wins_over_its_parent_and_llm_ids_carry_names(tmp_path):
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    path = run / "40-synthesis" / "deduped-findings.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    cm = doc["finding"][0]["control_mappings"]
    cm["mitre_attack"] = [
        {
            "technique": "T1078",
            "sub_technique": "T1078.004",
            "tactic": "TA0001",
            "rationale": "x" * 40,
        }
    ]
    cm["owasp_llm_top10"] = ["LLM01"]
    cm["atlas"] = ["AML.T0051"]
    doc["finding"][0]["trust_boundaries"] = ["tb-11223344"]
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    f = build_risk_intake(run)["findings"][0]
    assert f["framework_ids"]["mitre_attack"] == ["T1078.004"]
    assert f["framework_ids"]["atlas"] == ["AML.T0051"]
    assert f["framework_ids"]["owasp_llm_top10"] == [{"id": "LLM01", "name": "Prompt Injection"}]
    assert f["trust_boundaries"] == ["tb-11223344"]


def test_capabilities(intake):
    caps = _yaml("40-synthesis/deduped-capabilities.yaml")
    caps = next(v for v in caps.values() if isinstance(v, list))
    assert [c["id"] for c in intake["capabilities"]] == [c["id"] for c in caps]
    c = intake["capabilities"][0]
    assert {"id", "apd_goal", "title", "maturity", "scope", "evidence", "nist_800_53r5"} <= set(c)
    assert c["maturity"] in {"designed", "implemented", "tested", "operationalized"}


def test_attack_path_summary(intake):
    paths = _yaml("40-synthesis/attack-paths.yaml")["paths"]
    assert intake["attack_paths"]["total"] == len(paths)
    assert sum(intake["attack_paths"]["by_feasibility"].values()) == len(paths)


def test_deterministic_and_json_serialisable(intake):
    again = build_risk_intake(EXAMPLE)
    assert json.dumps(intake, sort_keys=True) == json.dumps(again, sort_keys=True)


def test_requires_synthesis(tmp_path):
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    (run / "40-synthesis" / "deduped-findings.yaml").unlink()
    with pytest.raises(RiskIntakeError, match="deduped-findings.yaml"):
        build_risk_intake(run)


def test_cli_writes_file(tmp_path):
    out = tmp_path / "intake.json"
    result = CliRunner().invoke(main, ["export-risk-intake", str(EXAMPLE), "--out", str(out)])
    assert result.exit_code == 0, result.output
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["schema"] == INTAKE_SCHEMA
    assert "findings" in result.output and str(out) in result.output


def test_cli_defaults_to_run_root(tmp_path):
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    result = CliRunner().invoke(main, ["export-risk-intake", str(run)])
    assert result.exit_code == 0, result.output
    assert (run / "risk-intake.json").exists()


def test_cli_fails_cleanly_before_synthesis(tmp_path):
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    (run / "40-synthesis" / "deduped-findings.yaml").unlink()
    result = CliRunner().invoke(main, ["export-risk-intake", str(run)])
    assert result.exit_code != 0
    assert "deduped-findings.yaml" in result.output


# --- the standalone export never writes through what is already at the target ---

def _partials(folder: Path) -> list[str]:
    return sorted(p.name for p in folder.iterdir() if p.name.endswith(".partial"))


@pytest.mark.parametrize("explicit_out", [False, True])
def test_cli_does_not_write_through_a_planted_symlink(tmp_path, explicit_out):
    """A run folder received from someone else may hold risk-intake.json as a link
    to a file elsewhere; the export must replace the link, not write through it."""
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    outside = tmp_path / "outside.txt"
    outside.write_text("keep me", encoding="utf-8")
    target = run / "risk-intake.json"
    target.symlink_to(outside)
    args = ["export-risk-intake", str(run)] + (["--out", str(target)] if explicit_out else [])
    result = CliRunner().invoke(main, args)
    assert result.exit_code == 0, result.output
    assert outside.read_text(encoding="utf-8") == "keep me"
    assert target.is_file() and not target.is_symlink()
    assert json.loads(target.read_text(encoding="utf-8"))["schema"] == INTAKE_SCHEMA
    assert _partials(run) == []


def test_cli_replaces_an_existing_file_and_leaves_no_temporary_file(tmp_path):
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    (run / "risk-intake.json").write_text("old", encoding="utf-8")
    result = CliRunner().invoke(main, ["export-risk-intake", str(run)])
    assert result.exit_code == 0, result.output
    assert json.loads((run / "risk-intake.json").read_text(encoding="utf-8"))["schema"] == (
        INTAKE_SCHEMA)
    assert _partials(run) == []


def test_failed_export_keeps_the_existing_file_and_leaves_no_temporary_file(tmp_path):
    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    (run / "risk-intake.json").write_text("old", encoding="utf-8")
    (run / "40-synthesis" / "deduped-findings.yaml").unlink()
    result = CliRunner().invoke(main, ["export-risk-intake", str(run)])
    assert result.exit_code != 0
    assert (run / "risk-intake.json").read_text(encoding="utf-8") == "old"
    assert _partials(run) == []


def test_a_write_that_fails_part_way_leaves_the_old_file_and_no_temporary_file(
    tmp_path, monkeypatch
):
    import os

    from apd_gauntlet import risk_intake

    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    target = run / "risk-intake.json"
    target.write_text("old", encoding="utf-8")

    def refuse(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", refuse)
    with pytest.raises(OSError, match="disk full"):
        risk_intake.write_risk_intake(run, target)
    assert target.read_text(encoding="utf-8") == "old"
    assert _partials(run) == []


@pytest.mark.skipif(not hasattr(__import__("os"), "umask"), reason="no umask")
def test_written_file_has_the_permissions_an_ordinary_new_file_gets(tmp_path):
    import os

    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    plain = tmp_path / "plain.txt"
    plain.write_text("x", encoding="utf-8")
    result = CliRunner().invoke(main, ["export-risk-intake", str(run)])
    assert result.exit_code == 0, result.output
    written = os.stat(run / "risk-intake.json").st_mode & 0o777
    assert written == os.stat(plain).st_mode & 0o777


# --- replacing an existing intake keeps how restricted it was ---

@pytest.mark.skipif(not hasattr(__import__("os"), "umask"), reason="no umask")
@pytest.mark.parametrize("mode", [0o600, 0o640, 0o644])
def test_replacing_a_regular_file_keeps_its_permissions(tmp_path, mode):
    """An intake holds security findings. One a person restricted to themselves must
    not become readable by others because it was exported again."""
    import os

    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    target = run / "risk-intake.json"
    target.write_text("old", encoding="utf-8")
    os.chmod(target, mode)
    old_umask = os.umask(0o022)
    try:
        result = CliRunner().invoke(main, ["export-risk-intake", str(run)])
    finally:
        os.umask(old_umask)
    assert result.exit_code == 0, result.output
    assert json.loads(target.read_text(encoding="utf-8"))["schema"] == INTAKE_SCHEMA
    assert os.stat(target).st_mode & 0o777 == mode


@pytest.mark.skipif(not hasattr(__import__("os"), "umask"), reason="no umask")
def test_build_report_also_keeps_a_restricted_intake_restricted(tmp_path):
    import os

    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    target = run / "risk-intake.json"
    target.write_text("old", encoding="utf-8")
    os.chmod(target, 0o600)
    result = CliRunner().invoke(main, ["build-report", str(run), "--quiet"])
    assert result.exit_code == 0, result.output
    assert os.stat(target).st_mode & 0o777 == 0o600


@pytest.mark.skipif(not hasattr(__import__("os"), "umask"), reason="no umask")
def test_a_link_at_the_target_does_not_lend_its_permissions(tmp_path):
    """Only a regular file's own restrictions are kept: what a link points at says
    nothing about how the run's intake should be protected."""
    import os

    run = tmp_path / "run"
    shutil.copytree(EXAMPLE, run)
    outside = tmp_path / "outside.txt"
    outside.write_text("keep me", encoding="utf-8")
    os.chmod(outside, 0o777)
    plain = tmp_path / "plain.txt"
    plain.write_text("x", encoding="utf-8")
    (run / "risk-intake.json").symlink_to(outside)
    result = CliRunner().invoke(main, ["export-risk-intake", str(run)])
    assert result.exit_code == 0, result.output
    assert os.stat(run / "risk-intake.json").st_mode & 0o777 == os.stat(plain).st_mode & 0o777
