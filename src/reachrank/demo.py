"""Scan the made-up shop for real, then draw the recorded results of eleven open source projects."""
from __future__ import annotations

import gzip
import json
from importlib import resources
from pathlib import Path

from .advisories import read
from .evaluate import totals
from .rank import GROUPS, ORDER, rank
from .reach import Project, Reach


def recorded() -> dict:
    return json.loads(gzip.decompress(resources.files("reachrank.bundled").joinpath("results.json.gz").read_bytes()))


def shop():
    with resources.as_file(resources.files("reachrank.bundled").joinpath("example")) as folder:
        project = Project([(folder / "app").resolve()], (folder / "packages").resolve())
        return rank(read(folder / "advisories.json"), {}, project, Reach(project))


def squares(rows: list[dict]) -> dict[str, str]:
    """Held-out findings with a known function, in two orders. 1 marks one whose function really ran."""
    known = [f for r in rows if r["set"] == "held out" for f in r["findings"] if f["functions"]]
    sev = sorted(known, key=lambda f: (-(f["severity"] or 0), f["id"], f["package"]))
    reach = sorted(known, key=lambda f: (ORDER.index(f["group"]), -(f["severity"] or 0), f["id"], f["package"]))
    return {"severity": "".join(str(int(f["ran"])) for f in sev), "reach": "".join(str(int(f["ran"])) for f in reach)}


def run(out: Path) -> str:
    from .cli import as_text
    data = recorded()
    rows, held = data["projects"], totals(data["projects"], "held out")
    sq = squares(rows)
    n = held["groups"]["called"]
    keep = ("package", "version", "summary", "severity", "group", "path", "functions", "id", "ran")
    page_data = {"groups": GROUPS, "squares": sq, "projects": [{"name": r["name"], "ref": r["ref"], "set": r["set"], "functions": r["functions"], "reached": r["reached"], "ran": r["ran"],
                 "missed": r["missed"], "findings": [{k: f[k] if k != "functions" else f[k][:3] for k in keep} for f in r["findings"]]} for r in rows]}
    ap = held["precision"]
    fill = {"DATA": json.dumps(page_data, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/"), "DATE": data["packages_as_of"], "FETCHED": data["advisories_fetched"],
            "KNOWN": held["located"], "ALL": held["findings"], "UNKNOWN": held["groups"]["unknown"], "TOP": n, "TOPREACH": sq["reach"][:n].count("1"), "TOPSEV": sq["severity"][:n].count("1"), "RAN": sq["reach"].count("1"),
            "MISS": f"{held['missed'] / held['ran']:.0%}", "RANFN": f"{held['ran']:,}", "WORST": f"{max(r['missed'] / r['ran'] for r in rows if r['set'] == 'held out'):.0%}",
            "BEST": f"{min(r['missed'] / r['ran'] for r in rows if r['set'] == 'held out'):.0%}", "CUT": f"{held['reached'] / held['functions']:.0%}", "UNREACHED": held["groups"]["loaded"] + held["groups"]["unused"],
            "POSSIBLE": held["groups"]["possible"], "RANPOSSIBLE": held["ran_by_group"]["possible"]}
    page = resources.files("reachrank.bundled").joinpath("page.html").read_text(encoding="utf-8")
    for k, v in fill.items():
        page = page.replace("{{" + k + "}}", str(v))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8")
    return "\n".join(["Live scan of the made-up shop:", as_text(shop()), "",
                      f"Recorded on {data['measured']}: 8 held-out open source projects, {held['findings']} findings, {held['located']} with a known unsafe function.",
                      f"  Of the {n} ranked first, {fill['TOPREACH']} hold a function that ran in the project's own tests. Sorted by severity: {fill['TOPSEV']} of {n}.",
                      f"  Average precision {ap['reach']:.2f}, by severity {ap['severity']:.2f}, by import only {ap['import']:.2f}.",
                      f"  Missed {fill['MISS']} of the {held['ran']:,} package functions that ran ({fill['BEST']} to {fill['WORST']} by project).", f"Wrote {out}"])
