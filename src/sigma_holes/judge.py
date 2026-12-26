"""Decide whether someone without admin rights can make an exclusion true.

The attacker in mind runs code as an ordinary user on the monitored machine. They choose the names of their files, the
folders under their control and the text of their command lines. They cannot write to C:\\Windows,
Program Files or /usr.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from sigma_holes.rules import Branch, Exclusion, Rule, Test, Value

HIGH, MEDIUM = "high", "medium"

REASONS = {  # level, why it is open, what to do
    "file-name": (
        HIGH,
        "checks only a file name, and any file can be renamed",
        "use the full path from the drive on",
    ),
    "folder-name": (
        HIGH,
        "checks a part of a path, and folders with these names can be made anywhere",
        "start the path with the drive, such as C:\\Program Files\\",
    ),
    "user-folder": (
        HIGH,
        "points to a place where ordinary users can create or replace files",
        "add something they cannot fake, such as the signer or a hash",
    ),
    "own-text": (
        HIGH,
        "looks for text that the attacker writes",
        "compare the program's full path instead",
    ),
    "file-details": (
        HIGH,
        "trusts the description inside a file, which its author can write",
        "compare the full path or the signer instead",
    ),
    "current-folder": (
        HIGH,
        "checks the current folder, and any program can be started from there",
        "check the program's path",
    ),
    "domain-part": (
        HIGH,
        "matches a part of a domain name, and anyone can register a name that has it",
        "use endswith with a dot first, such as .example.com",
    ),
    "shared-program": (
        MEDIUM,
        "excludes a system program that runs other people's code",
        "also check what the program was asked to do, or its parent",
    ),
}


def _names(text: str) -> frozenset[str]:
    return frozenset(text.split())


_PATH_FIELDS = _names("""
    image parentimage sourceimage originatingimage imageloaded processname newprocessname parentprocessname processpath
    parentprocesspath application modifyingapplication processnamebuffer filenamebuffer callerprocessname targetfilename
    sourcefilename exe initiatingprocessfolderpath folderpath path details
""")
_RUNS_CODE = _names("image sourceimage processname newprocessname processpath exe application modifyingapplication")
_TEXT_FIELDS = _names("""
    commandline parentcommandline processcommandline sourcecommandline initiatingprocesscommandline scriptblocktext
    payload contextinfo hostapplication a0 a1 a2 a3 cs-referer cs-uri-query c-uri-query c-uri cs-uri
""")
_AGENT_FIELDS = _names("c-useragent cs-user-agent cs(user-agent) useragent user_agent user-agent")
_DETAIL_FIELDS = _names("originalfilename company product description fileversion internalname legalcopyright")
_FILE_EVENTS = _names("process_creation image_load driver_load")
_FOLDER_FIELDS = _names("currentdirectory parentcurrentdirectory cwd")
_DOMAIN_FIELDS = _names("queryname destinationhostname query c-uri-host cs-host r-dns host_header dns.question.name")
_SHARED = _names("""
    bash busybox cmd cscript csi dash dllhost forfiles installutil java javaw mmc msbuild mshta msiexec node perl php
    powershell powershell_ise pwsh python python3 regasm regsvcs regsvr32 ruby rundll32 sh wmic wscript zsh
""")

_WINDOWS_SAFE = re.compile(
    r"^[a-z?*]?:?\\(?:windows|program files(?: \(x86\))?|programdata\\microsoft\\windows defender)(?:\\|$)", re.I
)
_USER_FOLDERS = re.compile(
    r"\\(?:users|appdata|temp|tmp)\\"
    r"|\\programdata\\(?!microsoft\\windows defender)"
    r"|\\windows\\(?:temp|tasks|tracing|debug\\wia|system32\\(?:tasks|spool\\drivers\\color)|syswow64\\tasks)(?:\\|$)"
    r"|^/(?:tmp|var/tmp|dev/shm|home|users|run/user)/",
    re.I,
)


@dataclass(frozen=True)
class Finding:
    rule: Rule
    selection: str
    field: str
    value: str
    line: int
    reason: str
    others: int = 0
    """How many more values of the same field are open too."""

    @property
    def level(self) -> str:
        return REASONS[self.reason][0]

    @property
    def why(self) -> str:
        return REASONS[self.reason][1]

    @property
    def advice(self) -> str:
        return REASONS[self.reason][2]


def inspect(rule: Rule) -> list[Finding]:
    """The exclusions of a rule that an ordinary user can satisfy."""
    findings: dict[tuple[str, int], Finding] = {}
    for exclusion in rule.exclusions:
        for finding in _exclusion(rule, exclusion):
            findings.setdefault((finding.selection, finding.line), finding)
    return sorted(findings.values(), key=lambda f: f.line)


def _exclusion(rule: Rule, exclusion: Exclusion) -> list[Finding]:
    """One finding for every test, or nothing when a single test cannot be satisfied or judged."""
    if not exclusion.sure or not exclusion.branches:
        return []
    found: list[Finding] = []
    for branch in exclusion.branches:
        if not branch.tests:
            return []
        for test in branch.tests:
            open_values = [(value, reason) for value in test.values if (reason := _judge(test, value, rule))]
            everything = "all" in test.modifiers
            if not open_values or (everything and len(open_values) < len(test.values)):
                return []
            order = list(REASONS)
            value, reason = min(open_values, key=lambda item: (REASONS[item[1]][0] != HIGH, order.index(item[1])))
            name = "|".join((test.name, *test.modifiers))
            found.append(
                Finding(rule, branch.selection, name, value.text or "", value.line, reason, len(open_values) - 1)
            )
    if any(f.level == MEDIUM for f in found):
        found = [f for f in found if f.level == MEDIUM]
    return found[:1]


def _judge(test: Test, value: Value, rule: Rule) -> str | None:
    """Why an attacker can make this test true, or None when they cannot or it is not known."""
    name, text = test.name.lower(), value.text
    known = {"contains", "startswith", "endswith", "all", "windash", "cased"}
    if not text or set(test.modifiers) - known or "%" in text:
        return None
    how = next((m for m in test.modifiers if m in ("contains", "startswith", "endswith")), "is")
    text = text.replace("\\\\", "\\")
    if how == "is" and text.startswith("*") and len(text) > 1:
        how, text = ("contains", text.strip("*")) if text.endswith("*") else ("endswith", text[1:])
    elif how == "is" and text.endswith("*"):
        how, text = "startswith", text[:-1]
    if not text.strip("*"):
        return None
    if name in _DETAIL_FIELDS:
        return "file-details" if rule.category in _FILE_EVENTS else None
    if name in _AGENT_FIELDS or (name in _TEXT_FIELDS and how != "is"):
        return "own-text"
    if name in _FOLDER_FIELDS:
        return "current-folder"
    if name in _DOMAIN_FIELDS:
        part = how in ("contains", "startswith") or (how == "endswith" and not text.startswith("."))
        return "domain-part" if part and re.search(r"[a-z]", text, re.I) else None
    if name == "details" and "\\" not in text:  # what is written to the registry
        return "own-text" if how != "is" else None
    if name in _PATH_FIELDS:
        reason = _path(how, text)
        if reason in (None, "file-name", "folder-name") and _conflict(test, how, text, rule.required):
            return None
        if reason == "file-name" and _about_names(rule):
            return None
        if (
            reason is None
            and name in _RUNS_CODE
            and how == "is"
            and _program(text) in _SHARED
            and not _fixed(test, rule.required)
        ):
            return "shared-program"
        return reason
    return None


def _about_names(rule: Rule) -> bool:
    """The rule looks for renamed programs, so the original name is not a hole but the harmless case."""
    details = any(test.name.lower() in _DETAIL_FIELDS for branch in rule.required for test in branch.tests)
    return details or re.search(r"\brenamed\b", rule.title, re.I) is not None


def _program(path: str) -> str:
    return re.sub(r"\.exe$", "", re.split(r"[\\/]", path)[-1].lower())


def _path(how: str, text: str) -> str | None:
    """Why a path can be had by an ordinary user. None for protected and unknown places."""
    if _USER_FOLDERS.search(text):
        return "user-folder"
    unix = "/" in text and "\\" not in text
    start = "/" if unix else "\\"
    drive = re.match(r"^[a-z?*]?:\\", text, re.I)
    if drive or (unix and how in ("is", "startswith")):
        if unix:
            return None
        if _WINDOWS_SAFE.match(text) or how == "contains" or "~" in text or len(text) <= 3:
            return None
        return "user-folder" if re.match(r"^[a-z]:\\[^\\]+\\", text, re.I) else None
    if how in ("is", "startswith"):
        return "file-name" if how == "is" and start not in text and "." in text else None
    parts = [part for part in text.split(start) if part]
    if not parts:
        return None
    return "folder-name" if len(parts) > 1 or text.endswith(start) else "file-name"


def _limits(test: Test, required: Iterable[Branch]) -> Iterable[tuple[str, list[str]]]:
    """What the rule itself demands from the same field."""
    for branch in required:
        for other in branch.tests:
            if other.name == test.name and not set(other.modifiers) - {"endswith"}:
                yield branch.selection, [(value.text or "").lower().replace("\\\\", "\\") for value in other.values]


def _fixed(test: Test, required: Iterable[Branch]) -> bool:
    return any(True for _ in _limits(test, required))


def _conflict(test: Test, how: str, text: str, required: Iterable[Branch]) -> bool:
    """The rule needs another file name in this field, so the exclusion can never apply."""
    if how not in ("is", "endswith"):
        return False
    ending = text.lower()
    return any(
        not any(ending.endswith(value.lstrip("*")) or value.endswith(ending) for value in values)
        for _, values in _limits(test, required)
    )
