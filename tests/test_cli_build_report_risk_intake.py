"""build-report writes <run>/risk-intake.json after the report (the risk
assessment app needs nothing but the run folder)."""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess

import pytest
import yaml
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


def test_relocated_report_leaves_the_run_folder_untouched_and_says_so(tmp_path):
    """--out builds the report away from the run (a committed or read-only run):
    nothing is written into the run folder, and one line says how to get the intake."""
    dst = _copy_example(tmp_path)
    before = sorted(p.relative_to(dst).as_posix() for p in dst.rglob("*"))
    out = tmp_path / "elsewhere"
    result = CliRunner().invoke(main, ["build-report", str(dst), "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert sorted(p.relative_to(dst).as_posix() for p in dst.rglob("*")) == before
    assert not (out / "risk-intake.json").exists()
    notice = [line for line in result.output.splitlines() if "risk-intake.json" in line]
    assert notice == [
        "risk-intake.json not written: --out puts the report outside the run folder. "
        f"To create it: apd-gauntlet export-risk-intake {dst}"
    ]


@pytest.mark.parametrize("extra", [["--quiet"], ["--no-risk-intake"]])
def test_relocated_report_notice_is_silenced(tmp_path, extra):
    dst = _copy_example(tmp_path)
    out = tmp_path / "elsewhere"
    result = CliRunner().invoke(main, ["build-report", str(dst), "--out", str(out), *extra])
    assert result.exit_code == 0, result.output
    assert "risk-intake" not in result.output
    assert not (dst / "risk-intake.json").exists()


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


def _break_attack_paths(dst):
    """A real input the report tolerates and the export chokes on (TypeError)."""
    path = dst / "40-synthesis" / "attack-paths.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    doc["paths"][0]["feasibility"] = ["high"]
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")


def test_unexpected_export_error_never_fails_the_report(tmp_path):
    dst = _copy_example(tmp_path)
    _break_attack_paths(dst)
    (dst / "risk-intake.json").write_text('{"stale": true}', encoding="utf-8")
    result = CliRunner().invoke(main, ["build-report", str(dst), "--quiet"])
    assert result.exit_code == 0, result.output
    assert "warning: risk-intake.json not written: " in result.output
    assert [p.name for p in dst.iterdir() if "risk-intake" in p.name] == []


def test_warning_goes_to_stderr_and_exit_code_stays_zero(tmp_path):
    dst = _copy_example(tmp_path)
    _break_attack_paths(dst)
    done = subprocess.run(
        ["apd-gauntlet", "build-report", str(dst), "--quiet"],
        capture_output=True, text=True, check=False,
    )
    assert done.returncode == 0, done.stderr
    assert "warning: risk-intake.json not written: " in done.stderr
    assert "risk-intake.json" not in done.stdout


def test_failed_write_leaves_no_partial_file(tmp_path, monkeypatch):
    dst = _copy_example(tmp_path)
    seen = {}

    def half_write(run_dir, out):
        seen["out"] = out
        out.write_text("{", encoding="utf-8")
        raise OSError("disk full")

    monkeypatch.setattr("apd_gauntlet.risk_intake.write_risk_intake", half_write)
    result = CliRunner().invoke(main, ["build-report", str(dst), "--quiet"])
    assert result.exit_code == 0, result.output
    # write_risk_intake itself writes beside the target and renames (test_risk_intake.py),
    # so build-report hands it the target; whatever a failed write left there is removed.
    assert seen["out"] == dst / "risk-intake.json"
    assert [p.name for p in dst.iterdir() if "risk-intake" in p.name] == []


def test_failed_rename_leaves_no_partial_file(tmp_path, monkeypatch):
    dst = _copy_example(tmp_path)

    real_replace = os.replace

    def busy(src, dst_path, **kwargs):
        if pathlib.Path(dst_path).name == "risk-intake.json":
            raise OSError("busy")
        return real_replace(src, dst_path, **kwargs)

    monkeypatch.setattr("os.replace", busy)
    result = CliRunner().invoke(main, ["build-report", str(dst), "--quiet"])
    assert result.exit_code == 0, result.output
    assert "warning: risk-intake.json not written: busy" in result.output
    assert [p.name for p in dst.iterdir() if "risk-intake" in p.name] == []


def test_warning_says_when_an_older_intake_could_not_be_removed(tmp_path, monkeypatch):
    dst = _copy_example(tmp_path)
    (dst / "risk-intake.json").write_text('{"stale": true}', encoding="utf-8")

    def fail(run_dir, out):
        raise RiskIntakeError("boom")

    real_unlink = pathlib.Path.unlink

    def stubborn(self, *args, **kwargs):
        if self.name == "risk-intake.json":
            raise PermissionError("locked")
        return real_unlink(self, *args, **kwargs)

    monkeypatch.setattr("apd_gauntlet.risk_intake.write_risk_intake", fail)
    monkeypatch.setattr(pathlib.Path, "unlink", stubborn)
    result = CliRunner().invoke(main, ["build-report", str(dst), "--quiet"])
    assert result.exit_code == 0, result.output
    assert "an older risk-intake.json is still in the run folder" in result.output
    assert (dst / "risk-intake.json").exists()


@pytest.mark.parametrize("planted", [".risk-intake.json.partial", "risk-intake.json"])
def test_planted_symlink_is_not_followed(tmp_path, planted):
    """A run folder received from someone else must not steer the write elsewhere."""
    dst = _copy_example(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("keep me", encoding="utf-8")
    (dst / planted).symlink_to(outside)
    result = CliRunner().invoke(main, ["build-report", str(dst), "--quiet"])
    assert result.exit_code == 0, result.output
    assert outside.read_text(encoding="utf-8") == "keep me"
    written = dst / "risk-intake.json"
    assert written.is_file() and not written.is_symlink()
    assert json.loads(written.read_text(encoding="utf-8"))["schema"] == "apd-gauntlet-risk-intake/1"
