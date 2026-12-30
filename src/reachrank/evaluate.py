"""Compare the ranking with functions that really ran while each project's own tests ran."""
from __future__ import annotations

import ast
import json
import warnings
from pathlib import Path

from .advisories import needed, read, top_modules
from .fixes import functions
from .rank import ORDER, load_diffs, rank
from .reach import Project, Reach

NESTED = ("<lambda>", "<listcomp>", "<dictcomp>", "<setcomp>", "<genexpr>")


def parse(path: Path) -> list[tuple[int, int, str]]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return functions(ast.parse(Path(path).read_bytes()))
    except SyntaxError:
        return []


def recorded(folder: Path, project: Project) -> set[tuple[str, str]]:
    """(module, function) pairs that ran with the project's own code below them on the call stack."""
    by_file, lines, out = {str(p): n for n, p in project.where.items()}, {}, set()
    for f in Path(folder).glob("run*.json"):
        for file, line, name in json.loads(f.read_text())["reached"]:
            m = by_file.get(file)
            if m is None or name in NESTED:
                continue
            if name == "<module>":
                out.add((m, ""))
                continue
            if m not in lines:
                lines[m] = {a: q for a, _, q in parse(Path(file))}
            if line in lines[m]:
                out.add((m, lines[m][line]))
    return out


def average_precision(order: list[bool]) -> float:
    hits, total = 0, 0.0
    for n, x in enumerate(order, 1):
        if x:
            hits += 1
            total += hits / n
    return total / hits if hits else 0.0


def expected_precision(groups: list[tuple], ran: list[bool], rounds: int = 200) -> float:
    """Average precision when ties are broken at random."""
    import random
    rng, n, total = random.Random(5), list(range(len(ran))), 0.0
    for _ in range(rounds):
        rng.shuffle(n)
        total += average_precision([ran[i] for i in sorted(n, key=lambda i: groups[i])])
    return total / rounds


def one(p: dict, data: Path, diffs: dict[str, str]) -> dict:
    home = (data / "projects" / p["name"]).resolve()
    site = next(home.glob("env/lib/python*/site-packages"))
    project = Project([home / "src" / p["app"]], site)
    reach = Reach(project)
    tops = set().union(*(top_modules(site, x) for x in needed(site, p["name"])))
    mine = lambda m: m.split(".")[0] in tops and m not in project.own
    ran = {k for k in recorded(data / f"traces{p['round']}" / p["name"], project) if mine(k[0])}
    fn = {k for k in ran if k[1]}
    found = rank(read(home / "advisories.json"), diffs, project, reach, p["name"])
    rows = []
    for f in found:
        did = any(tuple(x.split(":")) in ran for x in f.functions)
        rows.append({"id": f.advisory.id, "package": f.advisory.package, "version": f.advisory.version, "summary": f.advisory.summary, "severity": f.advisory.severity,
                     "group": f.group, "functions": f.functions, "path": f.path, "guesses": f.guesses, "note": f.note, "ran": did if f.functions else None})
    known = [r for r in rows if r["functions"]]
    order = {"reach": [(ORDER.index(r["group"]), -(r["severity"] or 0)) for r in known], "severity": [(-(r["severity"] or 0),) for r in known],
             "import": [(r["group"] == "unused", -(r["severity"] or 0)) for r in known]}
    did = [r["ran"] for r in known]
    return {"name": p["name"], "set": p["set"], "ref": p["ref"], "packages": len(needed(site, p["name"])),
            "functions": sum(len(parse(v)) for k, v in project.where.items() if mine(k) and "tests" not in k.split(".")),
            "reached": sum(1 for k in reach.cost if k[1] and mine(k[0])), "ran": len(fn), "missed": len(fn - set(reach.cost)), "missed_examples": sorted(f"{m}:{f}" for m, f in fn - set(reach.cost)),
            "missed_not_loaded": sum((m, "") not in reach.cost for m, _ in fn), "findings": rows,
            "precision": {k: expected_precision(v, did) for k, v in order.items()} if any(did) else None}


def evaluate(data: Path = Path("data"), config: Path = Path("scripts/projects.json")) -> list[dict]:
    c = json.loads(config.read_text())
    diffs = load_diffs(data / "fixes")
    return [one({**p, "round": c["round"]}, data, diffs) for p in c["projects"]]


def totals(rows: list[dict], which: str) -> dict:
    rows = [r for r in rows if r["set"] == which]
    all_ = [f for r in rows for f in r["findings"]]
    known = [f for f in all_ if f["functions"]]
    with_ap = [r["precision"] for r in rows if r["precision"]]
    return {"projects": len(rows), "functions": sum(r["functions"] for r in rows), "reached": sum(r["reached"] for r in rows), "ran": sum(r["ran"] for r in rows),
            "missed": sum(r["missed"] for r in rows), "findings": len(all_), "located": len(known), "groups": {g: sum(f["group"] == g for f in all_) for g in ORDER},
            "ran_by_group": {g: sum(bool(f["ran"]) for f in known if f["group"] == g) for g in ORDER},
            "precision": {k: sum(p[k] for p in with_ap) / len(with_ap) for k in ("reach", "severity", "import")} if with_ap else None}
