"""Download the advisory database and the fixes. Both are public, and each file is fetched once."""
from __future__ import annotations

import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from .advisories import Advisory

DATABASE = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
AGENT = {"User-Agent": "reachrank/0.1"}


def database(path: Path) -> Path:
    path = Path(path)
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        print(f"Downloading {DATABASE} (about 40 MB)", file=sys.stderr)
        part = path.with_suffix(".part")
        with urllib.request.urlopen(urllib.request.Request(DATABASE, headers=AGENT), timeout=60) as r, part.open("wb") as f:
            while chunk := r.read(1 << 20):
                f.write(chunk)
        part.rename(path)
    return path


def fixes(advisories: list[Advisory], folder: Path) -> None:
    """One request per second. Stops if GitHub refuses."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    wanted = {c: folder / (c.replace("/", "+") + ".diff") for a in advisories for c in a.commits}
    todo = {c: p for c, p in sorted(wanted.items()) if not p.exists()}
    if todo:
        print(f"Downloading {len(todo)} fixes from GitHub, one per second", file=sys.stderr)
    for c, path in todo.items():
        repo, sha = c.split("@")
        try:
            with urllib.request.urlopen(urllib.request.Request(f"https://github.com/{repo}/commit/{sha}.diff", headers=AGENT), timeout=30) as r:
                body = r.read(3_000_000)
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                raise OSError(f"GitHub refused ({e.code}). Try again later.") from e
            body = b""
        path.write_bytes(body)
        time.sleep(1)
