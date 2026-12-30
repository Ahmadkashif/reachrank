"""Find the advisories that apply to installed packages, and the functions each fix changed."""
from __future__ import annotations

import json
import re
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

from packaging.requirements import Requirement
from packaging.version import InvalidVersion, Version

COMMIT = re.compile(r"https://github\.com/([\w.-]+/[\w.-]+)/commit/([0-9a-f]{7,40})")
WORDS = {"LOW": 3.0, "MODERATE": 5.5, "MEDIUM": 5.5, "HIGH": 8.0, "CRITICAL": 9.5}


@dataclass
class Advisory:
    id: str
    package: str
    version: str
    summary: str
    severity: float | None                  # 0 to 10
    commits: list[str] = field(default_factory=list)    # owner/repo@sha of each fix
    aliases: list[str] = field(default_factory=list)
    named: list[str] = field(default_factory=list)      # module:attribute, when the advisory names it


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def installed(site: Path) -> dict[str, str]:
    """Package name to version, from the metadata folders in site-packages."""
    out = {}
    for info in sorted(Path(site).glob("*.dist-info")):
        meta = (info / "METADATA").read_text(encoding="utf-8", errors="replace").split("\n\n", 1)[0]
        name, version = re.search(r"^Name: (.+)$", meta, re.M), re.search(r"^Version: (.+)$", meta, re.M)
        if name and version:
            out[norm(name[1].strip())] = version[1].strip()
    return out


def needed(site: Path, project: str) -> set[str]:
    """The project's declared packages and everything they need in turn, without optional extras."""
    wants: dict[str, list[Requirement]] = {}
    for info in Path(site).glob("*.dist-info"):
        meta = (info / "METADATA").read_text(encoding="utf-8", errors="replace").split("\n\n", 1)[0]
        name = re.search(r"^Name: (.+)$", meta, re.M)
        if name:
            wants[norm(name[1].strip())] = [Requirement(r) for r in re.findall(r"^Requires-Dist: (.+)$", meta, re.M)]
    seen, todo = set(), [(norm(project), "")]
    while todo:
        name, extra = todo.pop()
        if (name, extra) in seen or name not in wants:
            continue
        seen.add((name, extra))
        for r in wants[name]:
            if r.marker is None or r.marker.evaluate({"extra": extra}):
                todo += [(norm(r.name), e) for e in ("", *sorted(r.extras))]
    return {n for n, _ in seen} - {norm(project)}


def top_modules(site: Path, package: str) -> set[str]:
    """Names one can import from an installed package, from its list of files."""
    for info in Path(site).glob("*.dist-info"):
        meta = (info / "METADATA").read_text(encoding="utf-8", errors="replace")
        if (m := re.search(r"^Name: (.+)$", meta, re.M)) and norm(m[1].strip()) == package:
            files = [line.split(",")[0] for line in (info / "RECORD").read_text(encoding="utf-8").splitlines()]
            return {f.split("/")[0].split(".")[0] for f in files if f.endswith((".py", ".so")) and not f.startswith(("..", "__pycache__"))}
    return set()


def hits(affected: dict, version: str) -> bool:
    if version in affected.get("versions", ()):
        return True
    try:
        v = Version(version)
        for r in affected.get("ranges", ()):
            if r.get("type") != "ECOSYSTEM":
                continue
            inside = False
            for e in r["events"]:
                if "introduced" in e:
                    inside = inside or e["introduced"] == "0" or v >= Version(e["introduced"])
                elif "fixed" in e and v >= Version(e["fixed"]):
                    inside = False
                elif "last_affected" in e and v > Version(e["last_affected"]):
                    inside = False
            if inside:
                return True
    except InvalidVersion:
        pass
    return False


def cvss3(vector: str) -> float | None:
    """Base score of a CVSS 3 vector (formula from the FIRST specification)."""
    m = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
    if not m.get("CVSS", "").startswith("3"):
        return None
    changed = m["S"] == "C"
    cia = {"H": 0.56, "L": 0.22, "N": 0.0}
    iss = 1 - (1 - cia[m["C"]]) * (1 - cia[m["I"]]) * (1 - cia[m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
    ease = 8.22 * {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]] * {"L": 0.77, "H": 0.44}[m["AC"]] * pr * {"N": 0.85, "R": 0.62}[m["UI"]]
    total = min(10, (1.08 if changed else 1) * (impact + ease))
    n = round(total * 100000)
    return n / 100000 if n % 10000 == 0 else (n // 10000 + 1) / 10


def severity(d: dict) -> float | None:
    for s in d.get("severity", ()):
        if s["type"] == "CVSS_V3" and (x := cvss3(s["score"])) is not None:
            return x
    return WORDS.get(str(d.get("database_specific", {}).get("severity", "")).upper())


def find(database: Path, packages: dict[str, str]) -> list[Advisory]:
    """Advisories in an OSV zip that affect these versions. Records that are aliases of each other become one."""
    groups: list[tuple[set, Advisory]] = []
    with zipfile.ZipFile(database) as z:
        for name in sorted(z.namelist()):               # GHSA records come before PYSEC records
            if name.startswith("MAL-"):
                continue
            raw = z.read(name)
            d = json.loads(raw)
            if d.get("withdrawn"):
                continue
            for a in d.get("affected", ()):
                p = a.get("package", {})
                pkg = norm(p.get("name", ""))
                if p.get("ecosystem") != "PyPI" or pkg not in packages or not hits(a, packages[pkg]):
                    continue
                commits = {f"{r}@{sha}" for ref in d.get("references", ()) for r, sha in COMMIT.findall(ref["url"])}
                named = [f"{m}:{i['attribute']}" for i in (a.get("ecosystem_specific") or {}).get("imports", ()) for m in i.get("modules", ())]
                new = Advisory(d["id"], pkg, packages[pkg], d.get("summary") or d.get("details", "").split("\n")[0][:160], severity(d), sorted(commits), sorted(d.get("aliases", ())), named)
                ids = {d["id"], *d.get("aliases", ())}
                old = next((g for g in groups if g[1].package == pkg and g[0] & ids), None)
                if old:
                    old[0].update(ids)
                    o = old[1]
                    o.commits = sorted({*o.commits, *new.commits})
                    o.named = o.named or new.named
                    o.aliases = sorted(old[0] - {o.id})
                    o.severity = o.severity if o.severity is not None else new.severity
                else:
                    groups.append((ids, new))
                break
    return [a for _, a in groups]


def save(found: list[Advisory], path: Path) -> None:
    path.write_text(json.dumps([asdict(a) for a in found], indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def read(path: Path) -> list[Advisory]:
    return [Advisory(**a) for a in json.loads(path.read_text(encoding="utf-8"))]
