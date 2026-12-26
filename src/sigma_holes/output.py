"""Show findings as text, Markdown, JSON or SARIF."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Sequence
from itertools import groupby
from typing import Any

from sigma_holes.judge import HIGH, REASONS, Finding
from sigma_holes.rules import Rule

HOME = "https://github.com/azimkhanrazdva/sigma-holes"


def summary(rules: Sequence[Rule], findings: Sequence[Finding]) -> str:
    excluding = sum(bool(rule.exclusions) for rule in rules)
    holes = len({(f.rule.path, f.rule.rule_id, f.rule.title) for f in findings})
    return f"{len(rules)} rules, {excluding} with exclusions, {holes} with an exclusion an attacker can satisfy"


def _shown(finding: Finding) -> str:
    more = f" (and {finding.others} more)" if finding.others else ""
    return f"{finding.field}: {finding.value}{more}"


def to_text(rules: Sequence[Rule], findings: Sequence[Finding]) -> str:
    lines: list[str] = []
    for path, group in groupby(findings, key=lambda f: f.rule.path):
        items = list(group)
        lines.append(f"{path}  {items[0].rule.title}")
        for f in items:
            lines.append(f"  line {f.line}  {f.level:<6} {f.selection}  {_shown(f)}")
            lines.append(f"      {f.why}; {f.advice}")
        lines.append("")
    return "\n".join([*lines, summary(rules, findings)]) + "\n"


def to_markdown(rules: Sequence[Rule], findings: Sequence[Finding]) -> str:
    lines = ["# Exclusions an attacker can satisfy", "", summary(rules, findings) + ".", ""]
    counts = Counter(f.reason for f in findings)
    if counts:
        lines += ["| Reason | Level | Findings |", "|---|---|---|"]
        lines += [f"| {REASONS[r][1]} | {REASONS[r][0]} | {n} |" for r, n in counts.most_common()]
        lines += ["", "| Rule | Line | Exclusion | Why | What to do |", "|---|---|---|---|---|"]
    for f in findings:
        shown = _shown(f).replace("|", "\\|").replace("`", "'")
        title = (f.rule.title or f.rule.path).replace("|", "\\|")
        lines.append(f"| {title} | {f.line} | `{f.selection}` `{shown}` | {f.why} | {f.advice} |")
    return "\n".join(lines) + "\n"


def _record(f: Finding) -> dict[str, Any]:
    return {
        "path": f.rule.path,
        "line": f.line,
        "title": f.rule.title,
        "id": f.rule.rule_id,
        "level": f.level,
        "reason": f.reason,
        "selection": f.selection,
        "field": f.field,
        "value": f.value,
        "other_values": f.others,
        "why": f.why,
        "advice": f.advice,
    }


def to_json(rules: Sequence[Rule], findings: Sequence[Finding]) -> str:
    counts = {"rules": len(rules), "with_exclusions": sum(bool(rule.exclusions) for rule in rules)}
    return json.dumps({**counts, "findings": [_record(f) for f in findings]}, ensure_ascii=False, indent=2) + "\n"


def to_sarif(rules: Sequence[Rule], findings: Sequence[Finding]) -> str:
    """SARIF 2.1.0, for example for GitHub code scanning."""
    used = sorted({f.reason for f in findings})
    kinds = [
        {
            "id": reason,
            "shortDescription": {"text": f"An exclusion {REASONS[reason][1]}"},
            "help": {"text": f"Fix: {REASONS[reason][2]}."},
        }
        for reason in used
    ]
    results = [
        {
            "ruleId": f.reason,
            "level": "warning" if f.level == HIGH else "note",
            "message": {"text": f"{f.selection}, {_shown(f)}: {f.why}. Fix: {f.advice}."},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.rule.path},
                        "region": {"startLine": f.line},
                    }
                }
            ],
        }
        for f in findings
    ]
    driver = {"name": "sigma-holes", "informationUri": HOME, "rules": kinds}
    schema = "https://json.schemastore.org/sarif-2.1.0.json"
    run = {"tool": {"driver": driver}, "results": results}
    return json.dumps({"$schema": schema, "version": "2.1.0", "runs": [run]}, ensure_ascii=False, indent=2) + "\n"


FORMATS = {"text": to_text, "markdown": to_markdown, "json": to_json, "sarif": to_sarif}
