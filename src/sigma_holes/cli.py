"""The sigma-holes command."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterable
from pathlib import Path

from sigma_holes import __version__
from sigma_holes.judge import HIGH, Finding, inspect
from sigma_holes.output import FORMATS, summary
from sigma_holes.rules import Rule, RuleError, load_rules

EXIT_CODES = "exit codes: 0 nothing found, 1 something found, 2 no rules or a file that cannot be read"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sigma-holes",
        description="Find exclusions in Sigma rules that an attacker can satisfy.",
        epilog=EXIT_CODES,
    )
    parser.add_argument("paths", nargs="+", type=Path, help="rule files or folders")
    parser.add_argument("--level", choices=("medium", "high"), default="medium", help="the lowest level to show")
    parser.add_argument("--format", choices=sorted(FORMATS), default="text")
    parser.add_argument("-o", "--output", type=Path, metavar="FILE", help="write the result to a file")
    parser.add_argument("--baseline", type=Path, metavar="FILE", help="leave out the findings saved in this file")
    parser.add_argument("--write-baseline", type=Path, metavar="FILE", help="save the findings and exit with 0")
    parser.add_argument("--version", action="version", version=__version__)
    return parser


def _files(paths: Iterable[Path]) -> list[Path]:
    found: list[Path] = []
    for path in paths:
        if path.is_dir():
            found += sorted(p for p in path.rglob("*") if p.suffix.lower() in (".yml", ".yaml") and p.is_file())
        else:
            found.append(path)
    return found


def _key(finding: Finding) -> str:
    """The same after the rule file moves or gets more lines."""
    return " / ".join((finding.rule.rule_id or finding.rule.path, finding.selection, finding.field, finding.value))


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    args = build_parser().parse_args(argv)
    rules: list[Rule] = []
    broken = False
    for path in _files(args.paths):
        try:
            rules += load_rules(path)
        except RuleError as error:
            broken = True
            print(f"sigma-holes: {error}", file=sys.stderr)
    if not rules:
        print("sigma-holes: no Sigma rules found", file=sys.stderr)
        return 2
    findings = [f for rule in rules for f in inspect(rule) if args.level != HIGH or f.level == HIGH]
    try:
        if args.write_baseline:
            keys = sorted({_key(f) for f in findings})
            args.write_baseline.write_text(json.dumps(keys, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
            print(f"{len(keys)} findings saved to {args.write_baseline}")
            return 2 if broken else 0
        if args.baseline:
            known = set(json.loads(args.baseline.read_text(encoding="utf-8")))
            findings = [f for f in findings if _key(f) not in known]
        text = FORMATS[args.format](rules, findings)
        if args.output:
            args.output.write_text(text, encoding="utf-8")
            print(summary(rules, findings))
        else:
            sys.stdout.write(text)
    except (OSError, ValueError) as error:
        print(f"sigma-holes: {error}", file=sys.stderr)
        return 2
    return 2 if broken else int(bool(findings))
