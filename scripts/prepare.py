"""Find the advisories for each installed project, and download the fixes they link (one per second)."""
import json
from pathlib import Path

from reachrank import fetch
from reachrank.advisories import find, installed, save

database = fetch.database(Path("data/osv/all.zip"))
for p in json.loads(Path("scripts/projects.json").read_text())["projects"]:
    home = Path("data/projects") / p["name"]
    found = find(database, installed(next(home.glob("env/lib/python*/site-packages"))))
    save(found, home / "advisories.json")
    fetch.fixes(found, Path("data/fixes"))
    print(p["name"], len(found))
