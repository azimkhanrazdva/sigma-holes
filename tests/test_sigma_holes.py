from __future__ import annotations

import json
from pathlib import Path

import pytest

from sigma_holes import RuleError, inspect, load_rules
from sigma_holes.cli import main

RULE = """\
title: {title}
id: 7f3b6a52-0000-4000-8000-000000000001
logsource:
    category: {category}
    product: windows
detection:
{detection}
"""


EXCLUDED = "selection:\n    EventID: 1\nfilter:\n    {}\ncondition: selection and not filter"


def write(folder: Path, detection: str, title: str = "Shell from Office", category: str = "process_creation") -> Path:
    path = folder / "rule.yml"
    body = "\n".join("    " + line for line in detection.strip("\n").splitlines())
    path.write_text(RULE.format(title=title, category=category, detection=body), encoding="utf-8")
    return path


def reasons(folder: Path, test: str, **options: str) -> list[str]:
    """The reasons for one exclusion with the given tests."""
    lines = "\n".join("    " + line for line in test.splitlines())
    path = write(
        folder, f"selection:\n    EventID: 1\nfilter:\n{lines}\ncondition: selection and not filter", **options
    )
    return [f.reason for rule in load_rules(path) for f in inspect(rule)]


@pytest.mark.parametrize(
    ("test", "reason"),
    [
        (r"Image|endswith: '\teams.exe'", "file-name"),
        (r"Image: '*\teams.exe'", "file-name"),
        (r"Image|endswith: '/cryptsetup'", "file-name"),
        (r"Image|endswith: '\Teams\teams.exe'", "folder-name"),
        (r"Image|contains: '\Program Files\'", "folder-name"),
        (r"ParentImage|contains: '\Windows\System32\'", "folder-name"),
        (r"Image|startswith: 'C:\Users\'", "user-folder"),
        (r"Image: 'C:\Users\*\AppData\Local\Teams\Teams.exe'", "user-folder"),
        (r"Image|startswith: 'C:\ProgramData\Vendor\'", "user-folder"),
        (r"Image|contains: ':\Windows\Temp\'", "user-folder"),
        (r"Image|startswith: 'C:\Tools\'", "user-folder"),
        ("exe|startswith: '/tmp/'", "user-folder"),
        ("CommandLine|contains: ' --update'", "own-text"),
        ("c-useragent: 'Monitoring'", "own-text"),
        ("Details|contains: 'ping'", "own-text"),
        ("Company: 'Contoso'", "file-details"),
        (r"CurrentDirectory: 'C:\Windows\System32\'", "current-folder"),
        ("QueryName|contains: 'microsoft.com'", "domain-part"),
        ("QueryName|endswith: 'microsoft.com'", "domain-part"),
        (r"Image: 'C:\Windows\System32\rundll32.exe'", "shared-program"),
    ],
)
def test_open(tmp_path: Path, test: str, reason: str) -> None:
    assert reasons(tmp_path, test) == [reason]


@pytest.mark.parametrize(
    "test",
    [
        r"Image|startswith: 'C:\Program Files\'",
        r"Image|startswith: 'C:\Program Files (x86)\Vendor\'",
        r"Image|contains: ':\Program Files\'",
        r"Image: 'C:\Windows\System32\svchost.exe'",
        r"Image|startswith: 'C:\ProgramData\Microsoft\Windows Defender\Platform\'",
        "exe|startswith: '/usr/bin/'",
        "Image: '/usr/sbin/cron'",
        "CommandLine: 'gpupdate /force'",
        "QueryName|endswith: '.microsoft.com'",
        "User|contains: 'AUTHORI'",
        "DestinationIp|cidr: '10.0.0.0/8'",
        r"Image|re: '.*\\teams\.exe'",
        r"Image|expand: '%tools%'",
        "Image: null",
        "Image: ''",
        "SomethingNew|contains: 'x'",
    ],
)
def test_closed_or_unknown(tmp_path: Path, test: str) -> None:
    assert reasons(tmp_path, test) == []


def test_every_part_of_an_exclusion_must_be_open(tmp_path: Path) -> None:
    name = r"Image|endswith: '\teams.exe'"
    assert reasons(tmp_path, name + "\nUser|contains: 'AUTHORI'") == []
    assert reasons(tmp_path, name + "\n" + r"Image|startswith: 'C:\Program Files\'") == []
    assert reasons(tmp_path, name + "\nCommandLine|contains: 'x'") == ["file-name"]


def test_lists_need_one_open_value_and_all_needs_every_one(tmp_path: Path) -> None:
    values = r"['C:\Program Files\a\', '\Teams\']"
    assert reasons(tmp_path, f"Image|contains: {values}") == ["folder-name"]
    assert reasons(tmp_path, f"Image|contains|all: {values}") == []


def test_file_details_only_in_events_about_files(tmp_path: Path) -> None:
    assert reasons(tmp_path, "Description|contains: 'error 19'", category="sysmon_error") == []


def test_rules_about_renamed_programs(tmp_path: Path) -> None:
    detection = r"""
selection:
    OriginalFileName: 'certutil.exe'
filter:
    Image|endswith: '\certutil.exe'
condition: selection and not filter
"""
    assert [f for rule in load_rules(write(tmp_path, detection)) for f in inspect(rule)] == []
    assert reasons(tmp_path, r"Image|endswith: '\a.exe'", title="Renamed Tool Execution") == []


def test_an_exclusion_that_can_never_apply(tmp_path: Path) -> None:
    detection = r"""
selection:
    Image|endswith: ['\winword.exe', '\excel.exe']
filter_other:
    Image|endswith: '\teams.exe'
filter_same:
    Image|endswith: '\Office16\excel.exe'
condition: selection and not 1 of filter_*
"""
    findings = [f for rule in load_rules(write(tmp_path, detection)) for f in inspect(rule)]
    assert [f.selection for f in findings] == ["filter_same"]


@pytest.mark.parametrize(
    ("condition", "found"),
    [
        ("selection and not filter_a", ["filter_a"]),
        ("selection and not 1 of filter_*", ["filter_a", "filter_b"]),
        ("selection and not all of filter_*", ["filter_a"]),
        ("selection and not (filter_a or filter_b)", ["filter_a", "filter_b"]),
        ("selection and not (filter_a and closed)", []),
        ("selection and not (filter_a and not closed)", []),
        ("(selection and not filter_a) or (selection and not filter_b)", ["filter_a", "filter_b"]),
        ("not filter_a and selection", ["filter_a"]),
        ("selection AND NOT filter_b", ["filter_b"]),
        ("selection and filter_a", []),
        ("1 of them", []),
        ("[selection and not filter_a, selection]", ["filter_a"]),
    ],
)
def test_conditions(tmp_path: Path, condition: str, found: list[str]) -> None:
    detection = rf"""
selection:
    EventID: 1
filter_a:
    Image|endswith: '\a.exe'
filter_b:
    - Image|startswith: 'C:\Windows\System32\'
    - ParentImage|endswith: '\b.exe'
closed:
    User: SYSTEM
condition: {condition}
"""
    findings = [f for rule in load_rules(write(tmp_path, detection)) for f in inspect(rule)]
    assert sorted(f.selection for f in findings) == found


@pytest.mark.parametrize(
    "condition", ["selection and not nothing", "selection and", "(selection", "selection selection", "1 of none_*"]
)
def test_broken_conditions(tmp_path: Path, condition: str) -> None:
    with pytest.raises(RuleError):
        list(load_rules(write(tmp_path, f"selection:\n    EventID: 1\ncondition: {condition}")))


def test_lines_and_other_values(tmp_path: Path) -> None:
    detection = r"""
selection:
    EventID: 1
filter:
    Image|endswith:
        - 'C:\Program Files\x\a.exe'
        - '\b.exe'
        - '\c.exe'
condition: selection and not filter
"""
    path = write(tmp_path, detection)
    finding = next(f for rule in load_rules(path) for f in inspect(rule))
    assert path.read_text(encoding="utf-8").splitlines()[finding.line - 1].strip() == r"- '\b.exe'"
    assert finding.others == 1


def test_documents_without_a_detection(tmp_path: Path) -> None:
    path = tmp_path / "rule.yml"
    path.write_text("title: Many\ncorrelation:\n    type: event_count\n---\nname: x\n", encoding="utf-8")
    assert list(load_rules(path)) == []


@pytest.fixture
def rules(tmp_path: Path) -> Path:
    folder = tmp_path / "rules"
    folder.mkdir()
    write(
        folder,
        EXCLUDED.format(r"Image|endswith: '\a.exe'"),
    )
    return folder


def test_formats(rules: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(rules)]) == 1
    text = capsys.readouterr().out
    assert "any file can be renamed" in text
    assert "1 rules, 1 with exclusions, 1 with an exclusion an attacker can satisfy" in text
    assert main([str(rules), "--format", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["reason"] == "file-name"
    saved = tmp_path / "out.sarif"
    assert main([str(rules), "--format", "sarif", "-o", str(saved)]) == 1
    run = json.loads(saved.read_text(encoding="utf-8"))["runs"][0]
    assert run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 10
    assert {r["ruleId"] for r in run["results"]} == {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert main([str(rules), "--format", "markdown"]) == 1


def test_baseline(rules: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    baseline = str(tmp_path / "known.json")
    assert main([str(rules), "--write-baseline", baseline]) == 0
    assert main([str(rules), "--baseline", baseline]) == 0
    path = rules / "rule.yml"
    path.write_text(
        "# a new first line\n" + path.read_text(encoding="utf-8").replace("a.exe", "b.exe"), encoding="utf-8"
    )
    assert main([str(rules), "--baseline", baseline]) == 1
    capsys.readouterr()


def test_level(tmp_path: Path) -> None:
    write(
        tmp_path,
        EXCLUDED.format(r"Image: 'C:\Windows\System32\cmd.exe'"),
    )
    assert main([str(tmp_path)]) == 1
    assert main([str(tmp_path), "--level", "high"]) == 0


def test_nothing_or_broken_files(rules: Path, tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    assert main([str(empty)]) == 2
    (rules / "broken.yml").write_text("a: [", encoding="utf-8")
    assert main([str(rules)]) == 2
    assert main([str(tmp_path / "none.yml")]) == 2
