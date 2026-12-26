"""Read Sigma rules with line numbers and work out what their conditions exclude."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, TypeAlias

import yaml

_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
_LIMIT = 500  # alternatives in one condition


class RuleError(ValueError):
    """The rule cannot be read."""


@dataclass(frozen=True)
class Value:
    text: str | None
    """None for null."""
    line: int


@dataclass(frozen=True)
class Test:
    """One line of a selection: a field, its modifiers and the values."""

    name: str
    """Empty for keywords."""
    modifiers: tuple[str, ...]
    values: tuple[Value, ...]
    line: int


@dataclass(frozen=True)
class Branch:
    """Tests that must all be true. A selection that is a list of maps has one branch for each map."""

    selection: str
    tests: tuple[Test, ...]


@dataclass(frozen=True)
class Exclusion:
    """One way to make the excluding part of a condition true: all these branches together."""

    branches: tuple[Branch, ...]
    sure: bool = True
    """False when the condition also needs something that cannot be judged, such as a "not" inside a "not"."""


@dataclass(frozen=True)
class Rule:
    path: str
    title: str
    rule_id: str
    exclusions: tuple[Exclusion, ...]
    category: str = ""
    required: tuple[Branch, ...] = field(default=())
    """What every match of the rule has."""


def load_rules(path: Path) -> Iterator[Rule]:
    """The rules of one file. Correlations and other documents without a detection are left out."""
    try:
        documents = list(yaml.compose_all(path.read_text(encoding="utf-8-sig"), Loader=_LOADER))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as error:
        raise RuleError(f"{path}: {error}") from error
    for document in documents:
        top = _mapping(document)
        if "detection" not in top:
            continue
        detection = _mapping(top["detection"])
        condition = detection.pop("condition", None)
        if condition is None:
            raise RuleError(f"{path}: the detection has no condition")
        detection.pop("timeframe", None)
        selections = {name: _branches(name, node) for name, node in detection.items()}
        exclusions: list[Exclusion] = []
        required: tuple[Branch, ...] = ()
        conditions = condition.value if isinstance(condition, yaml.SequenceNode) else [condition]
        for text in conditions:
            try:
                tree = _Condition(str(text.value), selections).parse()
            except RuleError as error:
                raise RuleError(f"{path}: {error}") from error
            exclusions += [e for part in _negated(tree) for e in _ways(part, selections)]
            if len(conditions) == 1:
                required = tuple(b[0] for name in _required(tree) if len(b := selections[name]) == 1)
        title, rule_id = (str(top[key].value) if key in top else "" for key in ("title", "id"))
        source = _mapping(top.get("logsource"))
        category = str(source["category"].value) if "category" in source else ""
        yield Rule(path.as_posix(), title, rule_id, tuple(dict.fromkeys(exclusions)), category, required)


def _mapping(node: yaml.Node | None) -> dict[str, yaml.Node]:
    return {str(key.value): value for key, value in node.value} if isinstance(node, yaml.MappingNode) else {}


def _values(node: yaml.Node) -> tuple[Value, ...]:
    items = node.value if isinstance(node, yaml.SequenceNode) else [node]
    return tuple(
        Value(None if item.tag.endswith(":null") else str(item.value), item.start_mark.line + 1)
        for item in items
        if isinstance(item, yaml.ScalarNode)
    )


def _branches(name: str, node: yaml.Node) -> tuple[Branch, ...]:
    if isinstance(node, yaml.MappingNode):
        tests = []
        for key, value in node.value:
            field_name, *modifiers = str(key.value).split("|")
            tests.append(Test(field_name, tuple(modifiers), _values(value), key.start_mark.line + 1))
        return (Branch(name, tuple(tests)),)
    if isinstance(node, yaml.SequenceNode) and any(isinstance(item, yaml.MappingNode) for item in node.value):
        return tuple(branch for item in node.value for branch in _branches(name, item))
    return (Branch(name, (Test("", ("contains",), _values(node), node.start_mark.line + 1),)),)


# A condition as nested tuples: ("name", x), ("not", a), ("and", a, b, ...), ("or", a, b, ...).
Tree: TypeAlias = tuple[Any, ...]


class _Condition:
    def __init__(self, text: str, selections: dict[str, tuple[Branch, ...]]) -> None:
        self.text = text
        self.names = list(selections)
        self.tokens: list[str] = re.findall(r"\(|\)|[^\s()]+", text.split("|")[0])
        self.position = 0

    def parse(self) -> Tree:
        tree = self.either()
        if self.position != len(self.tokens):
            raise RuleError(f"cannot read the condition {self.text!r}")
        return tree

    def peek(self) -> str:
        return self.tokens[self.position].lower() if self.position < len(self.tokens) else ""

    def take(self) -> str:
        if self.position >= len(self.tokens):
            raise RuleError(f"cannot read the condition {self.text!r}")
        self.position += 1
        return self.tokens[self.position - 1]

    def either(self) -> Tree:
        parts = [self.both()]
        while self.peek() == "or":
            self.take()
            parts.append(self.both())
        return parts[0] if len(parts) == 1 else ("or", *parts)

    def both(self) -> Tree:
        parts = [self.single()]
        while self.peek() == "and":
            self.take()
            parts.append(self.single())
        return parts[0] if len(parts) == 1 else ("and", *parts)

    def single(self) -> Tree:
        token = self.take()
        if token.lower() == "not":
            return ("not", self.single())
        if token == "(":  # noqa: S105
            tree = self.either()
            if self.take() != ")":
                raise RuleError(f"cannot read the condition {self.text!r}")
            return tree
        if self.peek() == "of" and (token.lower() in ("all", "any") or token.isdigit()):
            self.take()
            pattern = self.take()
            names = [n for n in self.names if pattern == "them" or fnmatchcase(n, pattern)]
            if pattern == "them":
                names = [n for n in names if not n.startswith("_")]
            if not names:
                raise RuleError(f"nothing is called {pattern!r}")
            kind = "and" if token.lower() == "all" else "or"
            return ("name", names[0]) if len(names) == 1 else (kind, *(("name", n) for n in names))
        if token not in self.names:
            raise RuleError(f"nothing is called {token!r}")
        return ("name", token)


def _negated(tree: Tree) -> Iterator[Tree]:
    kind, *parts = tree
    if kind == "not":
        yield parts[0]
    elif kind != "name":
        for part in parts:
            yield from _negated(part)


def _ways(tree: Tree, selections: dict[str, tuple[Branch, ...]]) -> list[Exclusion]:
    """Every way to make this part of the condition true."""
    kind, *parts = tree
    if kind == "name":
        return [Exclusion((branch,)) for branch in selections[parts[0]]]
    if kind == "not":
        return [Exclusion((), sure=False)]
    if kind == "or":
        return [way for part in parts for way in _ways(part, selections)][:_LIMIT]
    ways = [Exclusion(())]
    for part in parts:
        more = _ways(part, selections)
        ways = [Exclusion(a.branches + b.branches, a.sure and b.sure) for a in ways for b in more][:_LIMIT]
    return ways


def _required(tree: Tree) -> Iterator[str]:
    kind, *parts = tree
    if kind == "name":
        yield parts[0]
    elif kind == "and":
        for part in parts:
            yield from _required(part)
