"""A compact index of every finding the rollup counts (issue #68).

``40-synthesis/deduped-findings.yaml`` grows past what an agent's Read tool accepts
in one call (256 KB, or 25,000 tokens a chunk) at a few dozen findings. The report
writer ranks and summarises from this index instead: one short entry per finding,
with the file and line range of the full record, so it can open exactly one record
when it needs the detail.

The index lists the same corpus ``metrics.yaml`` counts (``rollup._load_deduped``):
the deduped findings, then the tier-4 findings of ``TIER4_FINDING_SOURCES``.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

INDEX_RELPATH = "40-synthesis/findings-index.yaml"
# Long enough to rank and to write a sentence from; short enough that an index of
# 150 findings is one read.
TITLE_LIMIT = 140
SUMMARY_LIMIT = 200


def _clip(value: Any, limit: int) -> str:
    text = " ".join(str(value).split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _record_nodes(root: yaml.Node | None) -> list[yaml.Node]:
    """The record nodes under a findings document's root key (singular or plural)."""
    if not isinstance(root, yaml.MappingNode):
        return []
    for key, value in root.value:
        if getattr(key, "value", None) in ("finding", "findings"):
            if isinstance(value, yaml.SequenceNode):
                return list(value.value)
            return [value]
    return []


def _defined_within(node: yaml.Node, start: int, end: int) -> bool:
    """True when ``node`` and everything under it is written between two offsets.

    An alias resolves to the node its anchor names, whose marks are where the
    anchor is. So a node written outside the span is one an alias brought in.
    """
    seen: set[int] = set()
    stack = [node]
    while stack:
        current = stack.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        if not start <= current.start_mark.index < end:
            return False
        if isinstance(current, yaml.MappingNode):
            for key, value in current.value:
                stack.extend((key, value))
        elif isinstance(current, yaml.SequenceNode):
            stack.extend(current.value)
    return True


def record_lines(path: Path) -> dict[str, tuple[int, int]]:
    """Map each record id in ``path`` to its (first, last) line, 1-based, inclusive.

    The range is the whole list item, so those lines alone parse as a one-item
    list. Nothing is guessed: a file that is missing or is not YAML gives no
    ranges, and neither does a record that shares a line with another (flow
    style) or that uses an anchor defined outside itself, since its lines alone
    would hold an alias with nothing to point at.
    """
    try:
        text = path.read_text(encoding="utf-8")
        root = yaml.compose(text)
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return {}
    spans: dict[str, tuple[int, int]] = {}
    used: dict[int, int] = {}
    for node in _record_nodes(root):
        if not isinstance(node, yaml.MappingNode):
            continue
        rid = next(
            (value.value for key, value in node.value
             if getattr(key, "value", None) == "id" and isinstance(value, yaml.ScalarNode)),
            None,
        )
        first = node.start_mark.line + 1
        # A block mapping's end mark is where the next token starts (a later line,
        # at any column); a flow mapping's, or the last record's in a file with no
        # final newline, is on its own last line. So count the lines of the text
        # the record actually holds, without what trails it.
        start, end = node.start_mark.index, node.end_mark.index
        last = first + text[start:end].rstrip().count("\n")
        for line in (first, last):
            used[line] = used.get(line, 0) + 1
        if (isinstance(rid, str) and rid and rid not in spans
                and _defined_within(node, start, end)):
            spans[rid] = (first, last)
    # A record that shares its first or last line with another cannot be read alone.
    return {
        rid: (first, last) for rid, (first, last) in spans.items()
        if used[first] == (2 if first == last else 1) and used[last] == (2 if first == last else 1)
    }


def build_findings_index(run_dir: Path) -> dict[str, Any]:
    """Build the index document for ``run_dir`` (see the module docstring)."""
    from .rollup import DEDUPED_FINDINGS, TIER4_FINDING_SOURCES, _load_deduped

    findings, _caps = _load_deduped(run_dir)
    lines: dict[str, dict[str, tuple[int, int]]] = {}
    entries: list[dict[str, Any]] = []
    for finding in findings:
        rid = finding.get("id")
        if not isinstance(rid, str) or not rid:
            continue
        rel = next(
            (path for prefix, path in TIER4_FINDING_SOURCES.items() if rid.startswith(prefix)),
            DEDUPED_FINDINGS,
        )
        if rel not in lines:
            lines[rel] = record_lines(run_dir / rel)
        entry: dict[str, Any] = {"id": rid}
        for key in ("severity", "apd_goal", "disposition"):
            if isinstance(finding.get(key), str):
                entry[key] = finding[key]
        if finding.get("title") is not None:
            entry["title"] = _clip(finding["title"], TITLE_LIMIT)
        if finding.get("summary") is not None:
            entry["summary"] = _clip(finding["summary"], SUMMARY_LIMIT)
        entry["file"] = rel
        if rid in lines[rel]:
            entry["first_line"], entry["last_line"] = lines[rel][rid]
        entries.append(entry)
    return {
        "schema_version": 1,
        "generated_by": "rollup",
        "count": len(entries),
        "findings": entries,
    }


def write_findings_index(run_dir: Path) -> Path:
    """Write ``40-synthesis/findings-index.yaml`` and return its path."""
    path = run_dir / INDEX_RELPATH
    path.write_text(
        yaml.safe_dump(build_findings_index(run_dir), sort_keys=False, allow_unicode=True,
                       width=1000),
        encoding="utf-8",
    )
    return path
