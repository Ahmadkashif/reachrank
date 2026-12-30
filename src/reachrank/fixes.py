"""Find which functions of the installed package a fix changed, from the fix commit's diff."""
from __future__ import annotations

import ast
import re
from pathlib import Path

HUNK = re.compile(r"^@@ -(\d+)(?:,\d+)? \+\d+(?:,\d+)? @@ ?(.*)")


def hunks(diff: str):
    """(path, blocks) for each changed Python file that is not a test.

    A block is (the function named in its heading, its lines with their sign).
    """
    path, block, blocks = None, None, []
    for line in diff.splitlines():
        if line.startswith("diff --git"):
            if path and blocks:
                yield path, blocks
            path, block, blocks = None, None, []
        elif line.startswith("--- "):
            p = line[4:].split("\t")[0]
            ok = p.startswith("a/") and p.endswith(".py") and not re.search(r"(^|/)(tests?|testing|docs?|examples?|benchmarks?)/|(^|/)(test_|setup\.py|conftest)", p[2:])
            path = p[2:] if ok else None
        elif line.startswith("+++ "):
            continue
        elif path and (m := HUNK.match(line)):
            block = []
            blocks.append((m[2], block))
        elif path and block is not None and line[:1] in (" ", "-", "+", ""):
            block.append((line[:1] or " ", line[1:]))
    if path and blocks:
        yield path, blocks


def functions(tree: ast.Module) -> list[tuple[int, int, str]]:
    """(first line, last line, qualified name) of every function, with decorators."""
    out = []

    def walk(node, prefix):
        for c in ast.iter_child_nodes(node):
            if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = prefix + c.name
                if not isinstance(c, ast.ClassDef):
                    out.append((min([c.lineno, *(d.lineno for d in c.decorator_list)]), c.end_lineno, name))
                walk(c, name + ".")
            else:
                walk(c, prefix)
    walk(tree, "")
    return out


def groups(block: list[tuple[str, str]]):
    """Each run of changed lines as (lines before, removed lines, lines after, is it only comments)."""
    n = 0
    while n < len(block):
        if block[n][0] == " ":
            n += 1
            continue
        end = n
        while end < len(block) and block[end][0] != " ":
            end += 1
        new = [t for _, t in block[n:end] if t.strip()]
        before = [t for s, t in block[:n] if s != "+"]
        after = [t for s, t in block[end:] if s != "+"]
        if new and not all(t.lstrip().startswith("#") for t in new):
            yield before, [t for s, t in block[n:end] if s == "-"], after
        n = end


def place(before: list[str], removed: list[str], after: list[str], lines: list[str]) -> list[int]:
    """Line numbers of the change in the installed file. Uses less and less context until it fits in one spot."""
    for width in (3, 2, 1, 0):
        b, a = before[len(before) - min(width, len(before)):], after[:width]
        old = [t.rstrip() for t in [*b, *removed, *a]]
        if not any(len(t.strip()) > 3 for t in old) or (width == 0 and not removed):
            continue
        at = [i for i in range(len(lines) - len(old) + 1) if lines[i:i + len(old)] == old]
        if len(at) == 1:
            first = at[0] + len(b) + 1
            if removed:
                return [first + n for n, t in enumerate(removed) if t.strip()]
            near = next((n for n in range(first - 1, at[0], -1) if lines[n - 1].strip()), first)
            return [near]
        if len(at) > 1:
            return []
    return []


def by_name(heading: str, before: list[str], spans: list[tuple[int, int, str]]) -> str | None:
    """The function the diff says it is in, when the installed file has exactly one of that name."""
    for text in [*reversed(before), heading]:
        if m := re.match(r"\s*(?:async\s+)?def\s+(\w+)", text):
            same = [f[2] for f in spans if f[2].split(".")[-1] == m[1]]
            return same[0] if len(same) == 1 else None
        if re.match(r"\s*class\s", text):
            return None
    return None


def changed(diff: str, site: Path) -> tuple[set[str], str]:
    """Functions (`package/file.py:Class.method`, or `:` alone for module level) that the fix changed.

    The second value says how: "located", or why nothing was found.
    """
    found, files = set(), 0
    for path, blocks in hunks(diff):
        parts = path.split("/")
        here = next((p for i in range(len(parts)) if (p := site.joinpath(*parts[i:])).is_file() and (i < len(parts) - 1 or len(parts) == 1)), None)
        if here is None:
            continue
        files += 1
        text = here.read_text(encoding="utf-8", errors="replace")
        rel = str(here.relative_to(site))
        try:
            spans = functions(ast.parse(text))
        except SyntaxError:
            continue
        lines = [x.rstrip() for x in text.splitlines()]
        for heading, block in blocks:
            for before, removed, after in groups(block):
                at = place(before, removed, after, lines)
                if not at and (name := by_name(heading, before, spans)):
                    found.add(f"{rel}:{name}")
                for n in at:
                    inner = max((f for f in spans if f[0] <= n <= f[1]), default=None, key=lambda f: f[0])
                    if inner:
                        found.add(f"{rel}:{inner[2]}")
                    elif not re.match(r"\s*(import|from|#|__version__|version|class|@|\W*$)\b", lines[n - 1]):
                        found.add(f"{rel}:")
    if any(not f.endswith(":") for f in found):         # a changed function says more than a changed constant
        found = {f for f in found if not f.endswith(":")}
    return found, "located" if found else "the fix changed no Python file of this package" if not files else "the changed code is not in the installed version"
