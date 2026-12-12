"""Risk-assessment intake export.

``build_risk_intake`` condenses a finished run into one JSON document that a
risk-assessment tool can import as the starting point of a risk register:

- the trust boundaries from the asset inventory, with the assets each crosses
- every post-synthesis finding (deduped specialist findings, then attack-path
  and threat-model findings) with its severity, evidence pointers, framework
  identifiers and, when the specialist recorded them, the boundaries it sits on
- the deduped capabilities with their maturity and evidence pointers
- a count of enumerated attack paths by feasibility

The document is neutral: it states what the review found and carries no
likelihood, loss estimate or risk rating, which belong to the assessor. It is
built only from the run directory, contains no timestamp, and is therefore
byte-for-byte reproducible for a given run.
"""
from __future__ import annotations

import json
import os
import secrets
import stat
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from . import __version__
from . import resources as _resources
from .validate import extract_records

INTAKE_SCHEMA = "apd-gauntlet-risk-intake/1"

# Identifier lists copied from ``control_mappings`` as written.
_PLAIN_ID_KEYS = (
    "nist_800_53r5",
    "cwe",
    "owasp_top10",
    "owasp_api_top10",
    "atlas",
    "masvs",
    "maswe",
)
_FEASIBILITY = ("high", "medium", "low")


class RiskIntakeError(Exception):
    """The run cannot be exported (missing or unreadable synthesis output)."""


def _load(path: Path, *, required: bool) -> Any:
    if not path.is_file():
        if required:
            raise RiskIntakeError(
                f"{path} not found: export-risk-intake needs a run that has "
                "completed synthesis (40-synthesis/deduped-findings.yaml)"
            )
        return None
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, OSError, UnicodeDecodeError) as exc:
        raise RiskIntakeError(f"{path} could not be read: {exc}") from exc


def _records(path: Path, root_key: str, *, required: bool = False) -> list[dict[str, Any]]:
    doc = _load(path, required=required)
    if not isinstance(doc, dict):
        if required:
            raise RiskIntakeError(f"{path} is not a mapping with a '{root_key}' list")
        return []
    return [r for r in extract_records(doc, root_key) if isinstance(r, dict)]


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _strings(value: Any) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _evidence(value: Any) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for ev in value if isinstance(value, list) else []:
        if isinstance(ev, dict):
            out.append(
                {
                    "artifact": _text(ev.get("artifact")),
                    "locator": _text(ev.get("locator")),
                    "excerpt": _text(ev.get("excerpt")),
                }
            )
    return out


def _attack_ids(value: Any) -> list[str]:
    """ATT&CK identifiers, the sub-technique in place of its parent when given."""
    out: list[str] = []
    for entry in value if isinstance(value, list) else []:
        if not isinstance(entry, dict):
            continue
        ident = entry.get("sub_technique") or entry.get("technique")
        if isinstance(ident, str) and ident not in out:
            out.append(ident)
    return out


def _llm_names() -> dict[str, str]:
    """Category names for the packaged OWASP LLM Top 10 edition.

    The run records bare ``LLMnn`` ids. Their meaning changes between OWASP
    editions, so the export carries the name beside the id and a consumer can
    match on the name.
    """
    path = _resources.data_dir() / "owasp_llm_top10.json"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    entries = doc.get("entries") if isinstance(doc, dict) else None
    return {
        e["category_id"]: e["name"]
        for e in entries or []
        if isinstance(e, dict)
        and isinstance(e.get("category_id"), str)
        and isinstance(e.get("name"), str)
    }


def _framework_ids(mappings: Any, llm_names: dict[str, str]) -> dict[str, Any]:
    cm = mappings if isinstance(mappings, dict) else {}
    out: dict[str, Any] = {key: _strings(cm.get(key)) for key in _PLAIN_ID_KEYS}
    out["mitre_attack"] = _attack_ids(cm.get("mitre_attack"))
    out["owasp_llm_top10"] = [
        {"id": ident, "name": llm_names.get(ident, "")}
        for ident in _strings(cm.get("owasp_llm_top10"))
    ]
    return dict(sorted(out.items()))


def _finding(rec: dict[str, Any], origin: str, llm_names: dict[str, str]) -> dict[str, Any]:
    rec_raw = rec.get("recommendation")
    recommendation = rec_raw if isinstance(rec_raw, dict) else {}
    return {
        "id": _text(rec.get("id")),
        "origin": origin,
        "agent": _text(rec.get("agent")),
        "apd_tier": _text(rec.get("apd_tier")),
        "apd_goal": _text(rec.get("apd_goal")),
        "disposition": _text(rec.get("disposition")),
        "severity": _text(rec.get("severity")),
        "confidence": _text(rec.get("confidence")),
        "title": _text(rec.get("title")),
        "summary": _text(rec.get("summary")),
        "evidence": _evidence(rec.get("evidence")),
        "framework_ids": _framework_ids(rec.get("control_mappings"), llm_names),
        "recommendation": {
            "posture": _text(recommendation.get("posture")),
            "summary": _text(recommendation.get("summary")),
        },
        "trust_boundaries": _strings(rec.get("trust_boundaries")),
        "merged_from": _strings(rec.get("merged_from")),
    }


def _capability(rec: dict[str, Any]) -> dict[str, Any]:
    cm_raw = rec.get("control_mappings")
    cm = cm_raw if isinstance(cm_raw, dict) else {}
    return {
        "id": _text(rec.get("id")),
        "agent": _text(rec.get("agent")),
        "apd_goal": _text(rec.get("apd_goal")),
        "title": _text(rec.get("title")),
        "description": _text(rec.get("description")),
        "maturity": _text(rec.get("maturity")),
        "scope": _text(rec.get("scope")),
        "caveats": _strings(rec.get("caveats")),
        "evidence": _evidence(rec.get("evidence")),
        "nist_800_53r5": _strings(cm.get("nist_800_53r5")),
    }


def _boundaries(run_dir: Path) -> list[dict[str, Any]]:
    inv = _load(run_dir / "00-context" / "asset-inventory.yaml", required=False)
    if not isinstance(inv, dict):
        return []
    assets: dict[str, dict[str, Any]] = {}
    raw_assets = inv.get("assets")
    for asset in raw_assets if isinstance(raw_assets, list) else []:
        if isinstance(asset, dict) and isinstance(asset.get("asset_id"), str):
            assets[asset["asset_id"]] = asset
    out: list[dict[str, Any]] = []
    raw = inv.get("trust_boundaries")
    for boundary in raw if isinstance(raw, list) else []:
        if not isinstance(boundary, dict) or not isinstance(boundary.get("boundary_id"), str):
            continue
        crosses = []
        for asset_id in _strings(boundary.get("crosses")):
            asset = assets.get(asset_id, {})
            crosses.append(
                {
                    "asset_id": asset_id,
                    "name": _text(asset.get("name")),
                    "asset_type": _text(asset.get("asset_type")),
                    "data_classifications": _strings(asset.get("data_classifications")),
                }
            )
        out.append(
            {
                "boundary_id": boundary["boundary_id"],
                "name": _text(boundary.get("name")),
                "crosses": crosses,
            }
        )
    return out


def _attack_paths(run_dir: Path) -> dict[str, Any]:
    doc = _load(run_dir / "40-synthesis" / "attack-paths.yaml", required=False)
    paths = doc.get("paths") if isinstance(doc, dict) else None
    paths = [p for p in paths if isinstance(p, dict)] if isinstance(paths, list) else []
    counts = Counter(p.get("feasibility") for p in paths)
    return {
        "total": len(paths),
        "by_feasibility": {level: counts.get(level, 0) for level in _FEASIBILITY},
    }


def _run_header(run_dir: Path) -> dict[str, Any]:
    cfg = _load(run_dir / ".apd-run.yaml", required=False)
    cfg = cfg if isinstance(cfg, dict) else {}
    domains = _strings(cfg.get("domains"))
    if not domains and isinstance(cfg.get("domain"), str):
        domains = [cfg["domain"]]
    return {
        "run_id": _text(cfg.get("run_id")) or run_dir.name,
        "domains": domains,
        "framework_version": _text(cfg.get("framework_version")),
    }


def build_risk_intake(run_dir: Path) -> dict[str, Any]:
    """Return the risk-assessment intake document for a synthesized run."""
    synth = run_dir / "40-synthesis"
    llm_names = _llm_names()
    sources = (
        ("specialist", synth / "deduped-findings.yaml", True),
        ("attack_path", synth / "attack-path.findings.yaml", False),
        ("threat_model", run_dir / "40-threat-model" / "threat-model.findings.yaml", False),
    )
    findings = [
        _finding(rec, origin, llm_names)
        for origin, path, required in sources
        for rec in _records(path, "finding", required=required)
    ]
    capabilities = [
        _capability(rec) for rec in _records(synth / "deduped-capabilities.yaml", "capability")
    ]
    return {
        "schema": INTAKE_SCHEMA,
        "generated_by": {"tool": "apd-gauntlet", "version": __version__},
        "run": _run_header(run_dir),
        "boundaries": _boundaries(run_dir),
        "findings": findings,
        "capabilities": capabilities,
        "attack_paths": _attack_paths(run_dir),
    }


def write_risk_intake(run_dir: Path, out: Path) -> dict[str, Any]:
    """Build the intake document and write it to ``out`` as UTF-8 JSON.

    The text goes to a new file beside ``out`` and is then renamed over it, so
    nothing already at ``out`` is written through: a run folder received from
    someone else may hold ``risk-intake.json`` as a link to a file elsewhere. A
    failure leaves ``out`` as it was and removes the new file.
    A regular file being replaced keeps its permission bits.
    """
    doc = build_risk_intake(run_dir)
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    # An intake holds security findings. A regular file already at the target keeps
    # its permissions, so one a person restricted stays restricted. A link there
    # lends nothing: what it points at says nothing about this file.
    keep_mode: int | None = None
    try:
        existing = os.lstat(out)
        if stat.S_ISREG(existing.st_mode):
            keep_mode = stat.S_IMODE(existing.st_mode)
    except OSError:
        pass
    # O_EXCL refuses a name that exists, link or not, and the name cannot be guessed.
    # A new target gets mode 0o666 cut down by the umask, like any newly created file.
    partial = out.with_name(f".{out.name}.{secrets.token_hex(8)}.partial")
    fd = os.open(
        partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666 if keep_mode is None else 0o600
    )
    try:
        if keep_mode is not None:
            os.chmod(partial, keep_mode)   # before any content is written
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(partial, out)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise
    return doc
