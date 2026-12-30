"""Print the projects one per line for the shell scripts: `install` or `trace` fields."""
import json
import sys

for p in json.load(open("scripts/projects.json"))["projects"]:
    if len(sys.argv) < 3 or p["name"] in sys.argv[2:]:
        print(p["name"], *((p["repo"], p["ref"], *p["extra"]) if sys.argv[1] == "install" else (p["app"], p["tests"])))
