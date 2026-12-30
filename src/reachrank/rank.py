"""Put the findings in order: what the project's code can reach comes first."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .advisories import Advisory, installed, needed, norm, top_modules
from .fixes import changed
from .reach import Project, Reach

GROUPS = {
    "called": "Your code calls it",
    "possible": "Your code may reach it",
    "unknown": "In use, but the unsafe function is not known",
    "loaded": "The file is loaded, the unsafe function is not reached",
    "unused": "Your code never loads it",
}
ORDER = list(GROUPS)


@dataclass
class Finding:
    advisory: Advisory
    group: str
    functions: list[str]                    # unsafe functions, as module:function
    path: list[str] = field(default_factory=list)       # calls that lead there
    guesses: int = 0
    note: str = ""


def locate(a: Advisory, diffs: dict[str, str], project: Project) -> tuple[list[tuple[str, str]], str]:
    """Unsafe functions as (module, function), from the advisory itself or from its fix."""
    if a.named:
        got = [project.find(n.replace(":", ".")) for n in a.named]
        return sorted({(g[1], g[2]) for g in got if g and g[0] == "function"}), "named in the advisory"
    names = {str(p.relative_to(project.site)): n for n, p in project.where.items() if project.site in p.parents}
    found, notes = set(), []
    for c in a.commits:
        if c in diffs:
            f, note = changed(diffs[c], project.site)
            notes.append(note)
            found |= {(names[p], fn) for p, _, fn in (x.partition(":") for x in f) if p in names}
    if any(f for _, f in found):
        found = {x for x in found if x[1]}
    return sorted(found), "located" if found else notes[0] if notes else "the advisory links no fix"


def rank(advisories: list[Advisory], diffs: dict[str, str], project: Project, reach: Reach, name: str = "") -> list[Finding]:
    """Only packages the project declares are ranked. If `name` is not installed there, all installed packages are."""
    wanted, out = needed(project.site, name) or set(installed(project.site)), []
    for a in advisories:
        if a.package not in wanted or a.package == norm(name):
            continue
        places, note = locate(a, diffs, project)
        if places:
            hit = min((p for p in places if p in reach.cost), key=lambda p: reach.cost[p], default=None)
            if hit:
                g = reach.cost[hit][0]
                path = [f"{m}:{f}" if f else m for m, f in reach.path(hit)]
                out.append(Finding(a, "possible" if g else "called", [f"{m}:{f}" for m, f in places], path, g, note))
            else:
                group = "loaded" if any((m, "") in reach.cost for m, _ in places) else "unused"
                out.append(Finding(a, group, [f"{m}:{f}" for m, f in places], note=note))
        else:
            tops = top_modules(project.site, a.package)
            out.append(Finding(a, "unknown" if any((t, "") in reach.cost for t in tops) else "unused", [], note=note))
    return sorted(out, key=lambda f: (ORDER.index(f.group), -(f.advisory.severity or 0), f.advisory.id))


def load_diffs(folder: Path) -> dict[str, str]:
    return {p.stem.replace("+", "/"): p.read_text(encoding="utf-8", errors="replace") for p in Path(folder).glob("*.diff")}
