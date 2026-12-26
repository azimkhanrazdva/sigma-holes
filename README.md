# sigma-holes

[![CI](https://github.com/azimkhanrazdva/sigma-holes/actions/workflows/ci.yml/badge.svg)](https://github.com/azimkhanrazdva/sigma-holes/actions/workflows/ci.yml)

Finds exclusions in [Sigma](https://sigmahq.io) rules that an attacker can satisfy. `Image|endswith: '\teams.exe'` keeps
Teams quiet, and also everything that is renamed to `teams.exe`.

Exclusions are added under the pressure of false positives and are [rarely taken out
again](https://arxiv.org/abs/2608.31062). Rule linters check style and syntax, and do not ask who else fits through the
exclusion. This tool does. [Кратко по-русски](#кратко-по-русски)

```console
$ pip install git+https://github.com/azimkhanrazdva/sigma-holes
$ sigma-holes examples/open.yml
examples/open.yml  Office Program Starts a Shell
  line 17  high   filter_main_updater  CommandLine|contains: ContosoUpdater
      looks for text that the attacker writes; compare the program's full path instead
  line 19  high   filter_main_addin  ParentImage|endswith: \Contoso\excel.exe
      checks a part of a path, and folders with these names can be made anywhere; start the path with the drive, such as C:\Program Files\

1 rules, 1 with exclusions, 1 with an exclusion an attacker can satisfy
```

Compare [the open rule](examples/open.yml) with [the closed one](examples/closed.yml).

## What it finds

The attacker in mind runs code as an ordinary user, without admin rights.

| Reason | Example | Level |
|---|---|---|
| `file-name` | `Image\|endswith: '\teams.exe'` | high |
| `folder-name` | `Image\|contains: '\Program Files\'`: anyone can make `C:\Users\me\Program Files\` | high |
| `user-folder` | `Image\|startswith: 'C:\ProgramData\Vendor\'`, `/tmp/` | high |
| `own-text` | `CommandLine\|contains: '--update'`, a user agent | high |
| `file-details` | `Company: 'Contoso'`: the author of a file writes it | high |
| `current-folder` | `CurrentDirectory: 'C:\Windows\System32\'` | high |
| `domain-part` | `QueryName\|endswith: 'microsoft.com'` also fits `evilmicrosoft.com` | high |
| `shared-program` | `Image: 'C:\Windows\System32\msiexec.exe'`: it runs other people's packages | medium |

It reads the condition, so `not 1 of filter_*`, `not (a and b)` and lists of maps work as in Sigma. An exclusion is
reported only when **all** of its parts can be satisfied: a renamed file does not help if the exclusion also asks for
`C:\Program Files\`. Rules about renamed programs are left out, because there the original name is the harmless case.

## On the public rules

SigmaHQ at commit 7e5653f, 3,807 rules, 2 seconds:

- 847 rules have exclusions, and **418 of them (49%) have at least one that an ordinary user can satisfy**.
- Of 2,156 separate exclusions 799 (37%) are open: 251 by text, 237 by file name, 163 by user folder, 104 by folder
  name, 44 by the other reasons.

Many of these are a deliberate trade. Chrome installs itself into the user's profile, and no path can describe it safely.
The point is to know which rules have such an exclusion, and to not rely on them alone.

A read-through of 50 random findings confirmed that each value can be satisfied. One had the wrong reason, which is
fixed. No attack was run, so this says nothing about how practical each one is.

## In CI

Accept what is there today and stop new ones:

```bash
sigma-holes rules/ --write-baseline sigma-holes.json
sigma-holes rules/ --baseline sigma-holes.json     # exit code 1 for a new finding
```

With `--format sarif` the findings show up in GitHub code scanning, on the line of the exclusion:

```yaml
- run: pip install git+https://github.com/azimkhanrazdva/sigma-holes
- run: sigma-holes rules/ --format sarif -o holes.sarif || true
- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: holes.sarif
```

`--format markdown` and `--format json` are there too. `--level high` hides the medium level. Exit codes: 0 nothing found,
1 something found, 2 no rules or a file that cannot be read.

## Limits

- Fields it does not know, regular expressions, placeholders, registry keys, accounts and addresses are treated as not
  satisfiable. No finding does not mean that an exclusion is safe.
- It does not consider attackers with admin rights, forged parent processes or programs hijacked in their own folder.
- Folder permissions are the Windows and Linux defaults, not yours.

## Related tools

- [sigma-review](https://github.com/azimkhanrazdva/sigma-review): sigma-shift, sigma-holes and sigma-overlap together as a GitHub Action
- [sigma-shift](https://github.com/azimkhanrazdva/sigma-shift): which events a changed Sigma rule no longer catches
- [sigma-overlap](https://github.com/azimkhanrazdva/sigma-overlap): Sigma rules that are completely inside another rule
- [fp-sieve](https://github.com/azimkhanrazdva/fp-sieve): exclusions for false alerts, tested against your closed alerts

## Кратко по-русски

Инструмент находит в правилах Sigma исключения, под которые атакующий может подстроиться без прав администратора:
переименовать файл, создать папку с нужным именем, дописать текст в командную строку. Для каждого он показывает строку,
причину и способ исправить. В публичном наборе SigmaHQ такое исключение есть у 418 из 847 правил с исключениями. Чтобы
не разбирать всё сразу, сохраните текущие находки в baseline, и CI остановит только новые.

## Development

```bash
pip install -e ".[dev]"
pytest && ruff check . && ruff format --check . && mypy
```

Apache-2.0. The Sigma rules themselves are not part of this repository.
