"""Turn a full evaluation (JSON on standard input) into the file the demo reads."""
import gzip
import json
import sys
from pathlib import Path

rows = json.load(sys.stdin)
for r in rows:
    r["missed_examples"] = r["missed_examples"][:: max(1, len(r["missed_examples"]) // 10)]
body = {"measured": "2026-12-31", "advisories_fetched": "2026-12-31", "packages_as_of": json.loads(Path("scripts/projects.json").read_text())["date"], "projects": rows}
Path("src/reachrank/bundled/results.json.gz").write_bytes(gzip.compress(json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode(), 9, mtime=0))
