from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import demo, evaluate, fetch
from .advisories import find, installed
from .rank import GROUPS, Finding, load_diffs, rank
from .reach import Project, Reach


def as_text(found: list[Finding]) -> str:
    out = [f"{len(found)} findings"]
    for g, title in GROUPS.items():
        some = [f for f in found if f.group == g]
        if some:
            out.append(f"\n{title.upper()} ({len(some)})")
        for f in some:
            a = f.advisory
            out.append(f"  {a.id}  {a.package} {a.version}  severity {a.severity if a.severity is not None else 'unknown'}  {a.summary[:90]}")
            if f.path:
                out.append("      " + " > ".join(f.path))
    return "\n".join(out)


def scan(a) -> int:
    site = a.packages.resolve()
    if not a.code.is_dir() or not site.is_dir():
        raise ValueError("the code folder and the packages folder must exist")
    packages = installed(site)
    if not packages:
        raise ValueError(f"no installed packages in {site}. Give the site-packages folder of the project's environment")
    found = find(fetch.database(a.cache / "osv.zip"), packages)
    fetch.fixes(found, a.cache / "fixes")
    project = Project([a.code.resolve()], site)
    if not project.own:
        raise ValueError(f"no Python files in {a.code}")
    print(as_text(rank(found, load_diffs(a.cache / "fixes"), project, Reach(project), a.name)))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="reachrank", description="Rank known security holes by whether your Python code can reach them.")
    sub = p.add_subparsers(required=True)
    s = sub.add_parser("scan", help="scan a project (downloads the advisory database and the fixes once)")
    s.add_argument("code", type=Path, help="folder of the project's own package")
    s.add_argument("--packages", type=Path, required=True, help="site-packages folder of its environment")
    s.add_argument("--name", default="", help="the project's name, if it is installed there too: only what it declares is ranked")
    s.add_argument("--cache", type=Path, default=Path("data/cache"))
    s.set_defaults(run=scan)
    s = sub.add_parser("evaluate", help="repeat the measurements, after the scripts in scripts/ have filled data/")
    s.set_defaults(run=lambda a: print(json.dumps(evaluate.evaluate(), indent=1)) or 0)
    s = sub.add_parser("demo", help="scan a made-up shop, show recorded results, write demo/index.html (offline)")
    s.add_argument("--out", type=Path, default=Path("demo/index.html"))
    s.set_defaults(run=lambda a: print(demo.run(a.out)) or 0)
    a = p.parse_args(argv)
    try:
        return a.run(a)
    except (OSError, ValueError) as e:
        print(f"reachrank: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
