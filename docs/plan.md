# Plan

**Goal:** show which exclusions of a Sigma rule set an ordinary user can satisfy, precisely enough to run in CI.

- [x] **1. Rules** (`rules.py`): YAML with line numbers, conditions as a tree, every way to make the negated part true.
- [x] **2. Judgement** (`judge.py`): one reason for each open value. All parts of an exclusion must be open.
- [x] **3. Output** (`output.py`, `cli.py`): text, Markdown, JSON, SARIF, a baseline that survives moved lines.
- [x] **4. Check on real rules**: all of SigmaHQ without an error, random findings and random silent exclusions read.

## Later

- Regular expressions in the path fields.
- A list of your own protected folders and fields.
- `Image|startswith` together with `Image|endswith` for shared programs.
