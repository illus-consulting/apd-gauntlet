"""build-report writes <run>/risk-intake.json after the report (the risk
assessment app needs nothing but the run folder)."""
from __future__ import annotations

import json
import pathlib
import shutil

import pytest
from apd_gauntlet.cli import main
from apd_gauntlet.risk_intake import RiskIntakeError
from click.testing import CliRunner

REPO = pathlib.Path(__file__).parent.parent
EXAMPLE = REPO / "examples" / "apd-20260601-claim-event-bus" / "expected"


def _copy_example(tmp_path):
    dst = tmp_path / "run"
    shutil.copytree(EXAMPLE, dst)
    return dst


def test_build_report_writes_risk_intake(tmp_path):
    dst = _copy_example(tmp_path)
    result = CliRunner().invoke(main, ["build-report", str(dst), "--quiet"])
    assert result.exit_code == 0, result.output
    written = dst / "risk-intake.json"
    assert json.loads(written.read_text(encoding="utf-8"))["schema"] == "apd-gauntlet-risk-intake/1"
    ref = tmp_path / "ref.json"
    exported = CliRunner().invoke(main, ["export-risk-intake", str(dst), "--out", str(ref)])
    assert exported.exit_code == 0, exported.output
    assert written.read_bytes() == ref.read_bytes()


def test_build_report_twice_gives_identical_intake(tmp_path):
    dst = _copy_example(tmp_path)
    CliRunner().invoke(main, ["build-report", str(dst), "--quiet"])
    first = (dst / "risk-intake.json").read_bytes()
    (dst / "risk-intake.json").write_text("{}", encoding="utf-8")
    CliRunner().invoke(main, ["build-report", str(dst), "--quiet"])
    assert (dst / "risk-intake.json").read_bytes() == first


def test_no_risk_intake_flag_skips_the_file(tmp_path):
    dst = _copy_example(tmp_path)
    result = CliRunner().invoke(main, ["build-report", str(dst), "--quiet", "--no-risk-intake"])
    assert result.exit_code == 0, result.output
    assert not (dst / "risk-intake.json").exists()


def test_relocated_report_leaves_the_run_folder_untouched(tmp_path):
    """--out builds the report away from the run (a committed or read-only run):
    nothing is written into the run folder, the intake included."""
    dst = _copy_example(tmp_path)
    before = sorted(p.relative_to(dst).as_posix() for p in dst.rglob("*"))
    out = tmp_path / "elsewhere"
    result = CliRunner().invoke(main, ["build-report", str(dst), "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert sorted(p.relative_to(dst).as_posix() for p in dst.rglob("*")) == before
    assert not (out / "risk-intake.json").exists()
    assert "risk-intake.json" not in result.output


@pytest.mark.parametrize("exc", [RiskIntakeError("boom"), OSError("read-only")])
def test_failed_export_warns_and_report_still_succeeds(tmp_path, monkeypatch, exc):
    dst = _copy_example(tmp_path)

    def fail(run_dir, out):
        raise exc

    monkeypatch.setattr("apd_gauntlet.risk_intake.write_risk_intake", fail)
    result = CliRunner().invoke(main, ["build-report", str(dst), "--quiet"])
    assert result.exit_code == 0, result.output
    assert f"warning: risk-intake.json not written: {exc}" in result.output
    assert not (dst / "risk-intake.json").exists()
    assert [p.name for p in dst.iterdir() if "risk-intake" in p.name] == []


def test_failed_export_removes_an_intake_left_by_an_earlier_build(tmp_path, monkeypatch):
    """A stale intake beside a fresh report would be imported as if it were current."""
    dst = _copy_example(tmp_path)
    (dst / "risk-intake.json").write_text('{"stale": true}', encoding="utf-8")

    def fail(run_dir, out):
        raise RiskIntakeError("boom")

    monkeypatch.setattr("apd_gauntlet.risk_intake.write_risk_intake", fail)
    result = CliRunner().invoke(main, ["build-report", str(dst), "--quiet"])
    assert result.exit_code == 0, result.output
    assert not (dst / "risk-intake.json").exists()


def test_quiet_prints_no_intake_line_and_default_prints_one(tmp_path):
    dst = _copy_example(tmp_path)
    quiet = CliRunner().invoke(main, ["build-report", str(dst), "--quiet"])
    assert "risk-intake.json" not in quiet.output
    loud = CliRunner().invoke(main, ["build-report", str(dst)])
    assert f"wrote {dst / 'risk-intake.json'}: " in loud.output


@pytest.mark.parametrize("command", ["validate", "audit-report", "summarize"])
def test_other_commands_ignore_the_intake_file(tmp_path, command):
    dst = _copy_example(tmp_path)
    CliRunner().invoke(main, ["build-report", str(dst), "--quiet", "--no-risk-intake"])
    before = CliRunner().invoke(main, [command, str(dst)])
    CliRunner().invoke(main, ["build-report", str(dst), "--quiet"])
    after = CliRunner().invoke(main, [command, str(dst)])
    assert (dst / "risk-intake.json").exists()
    assert (after.exit_code, after.output) == (before.exit_code, before.output)
