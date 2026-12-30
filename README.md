# reachrank

A security scan of a Python project lists every known hole in every package it uses, sorted by a severity score from someone who has never seen the project. reachrank follows the calls from your code into those packages and puts the holes your code can reach first, with the path that leads there.

![The demo page: two rows of squares that compare sorting by severity with sorting by reach](demo/screenshot.png)

## Quick start

```sh
uv run reachrank demo       # offline: scans a small made-up shop and writes demo/index.html
uv run reachrank scan path/to/yourpackage --packages path/to/.venv/lib/python3.12/site-packages --name yourproject
uv run pytest
```

`scan` downloads the advisory database once (about 40 MB) and then the fixes that apply to you, one per second. It reads your code and your packages as text and never runs them.

## How it works

1. **Find.** Installed versions are matched against the open advisory database OSV. Records of the same hole are joined.
2. **Locate.** Advisories for Python rarely name the unsafe function. reachrank takes the fix that the advisory links, finds the changed lines in the installed version, and notes the functions they are in.
3. **Follow.** It reads the syntax tree of your code and your packages, and follows imports, calls, inheritance, tables of functions and names built at run time such as `"visit_" + kind`. A call that it can match by name only is a guess, and it keeps the path with the fewest guesses.
4. **Rank.** Five groups: your code calls it, your code may reach it (at least one guess), the unsafe function is not known, the file is loaded but the function is not reached, never loaded. Severity breaks ties.

No language model is used.

## Measured results

Eleven open source projects were installed with the package versions of 2022-03-01 and checked against advisories fetched on 2026-12-31. To see what really runs, each project's own tests were run while every function call was recorded. A function counts as "ran" when the project's own code was on the call stack.

Three projects were used to design the method (httpie, cookiecutter, httpbin). The numbers below are from the first run on the other eight, and the method was not changed after it.

| 8 held-out projects | |
|---|---|
| Findings in declared packages | 244 |
| With a known unsafe function | 139 |
| Unsafe function ran in the tests | 22 |

| Order of the 139 | Ran, in the first 36 | Average precision, mean of 6 projects |
|---|---|---|
| reachrank | 17 | 0.64 |
| Loaded packages first, then severity | 6 | 0.33 |
| Severity | 4 | 0.27 |

36 is the size of the first group. Two projects had no hole that ran, so they have no average precision. reachrank was better than severity in 5 of the 6, and worse in nbconvert (0.38 against 0.46).

**What it misses.** 6,518 package functions ran, and reachrank had called 530 of them (8%) unreachable. By project this is 2% to 24%. The worst are twine, where the `keyring` package loads its back ends as plug-ins, and mkdocs, where YAML classes are chosen while it runs. None of the 22 holes that ran was called unreachable, but 22 is a small number.

To repeat the measurements (about 20 minutes, 700 MB in `data/`, runs the projects' own tests on your computer):

```sh
sh scripts/setup.sh && sh scripts/trace.sh
uv run python scripts/prepare.py
uv run reachrank evaluate > data/eval.json
python3 scripts/pack.py < data/eval.json
```

## Limits

- **The list gets better sorted, and not much shorter.** Only 23 of 244 findings could be set aside as not reached. Name matching connects a lot: it calls 47% of all package functions reachable.
- For 103 of 244 findings the unsafe function is not known: the advisory links no fix, the fix is in C or Rust, or the old code is not in the installed version.
- "Did not run in the tests" is not "cannot run". The recording shows only what is certain to run. Some tests also failed or were cut off by a time limit, because they need a network or newer tools.
- Code that a web framework runs before it calls your code has none of your code on the call stack, so it is not counted as "ran".
- Plug-ins found through entry points, and code written at run time by template engines, are not followed.
- Reached does not mean that an attacker can use it. That depends on settings and input, which reachrank does not see.
- A fix can also change code that was safe, so a located function is a strong hint and not proof.

This is not security advice.

## Data

Advisories: GitHub Advisory Database and PyPI Advisory Database (CC BY 4.0), through OSV. See `DATA_LICENSES.md`. The code is MIT.
