"""All packages, projects and advisories in these tests are made up."""
import json
import zipfile
from pathlib import Path

import pytest

from reachrank import cli, demo, fetch
from reachrank.advisories import Advisory, cvss3, find, installed, needed
from reachrank.evaluate import average_precision, recorded, totals
from reachrank.fixes import changed
from reachrank.rank import rank
from reachrank.reach import Project, Reach


def write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


@pytest.fixture
def build(tmp_path):
    def make(app: str, **packages) -> Reach:
        write(tmp_path / "app/shop", {"__init__.py": app})
        for name, files in packages.items():
            write(tmp_path / "site" / name, {"__init__.py": files} if isinstance(files, str) else files)
            write(tmp_path / f"site/{name}-1.0.dist-info", {"METADATA": f"Name: {name}\nVersion: 1.0\n", "RECORD": f"{name}/__init__.py,,\n"})
        return Reach(Project([tmp_path / "app"], tmp_path / "site"))
    return make


def test_follows_calls_through_imports_and_re_exports(build):
    r = build("from lib import go\ndef f():\n    go()\n", lib={"__init__.py": "from .core import go", "core.py": "def go():\n    return deep()\ndef deep(): pass\ndef other(): pass\n"})
    assert r.cost["lib.core", "deep"][0] == 0
    assert ("lib.core", "other") not in r.cost
    assert r.path(("lib.core", "deep")) == [("shop", "f"), ("lib.core", "go"), ("lib.core", "deep")]


def test_import_inside_a_function_that_is_not_reached_does_not_load(build):
    r = build("import lib\nlib.a()\n", lib={"__init__.py": "def a(): pass\ndef b():\n    from . import heavy\n", "heavy.py": "x = 1"})
    assert ("lib", "a") in r.cost and ("lib.heavy", "") not in r.cost


def test_method_on_an_unknown_object_is_a_guess(build):
    lib = "class A:\n    def run(self): pass\nclass B:\n    def run(self): pass\ndef make(): return A()\n"
    r = build("import lib\ndef f(x):\n    lib.make()\n    x.run()\n", lib=lib)
    assert r.cost["lib", "A.run"][0] == 1
    assert ("lib", "B.run") not in r.cost       # nothing ever makes a B


def test_inherited_and_overridden_methods(build):
    lib = "class Base:\n    def go(self): self.step()\n    def step(self): pass\nclass Child(Base):\n    def step(self): pass\nclass Stranger:\n    def step(self): pass\n"
    r = build("import lib\nlib.Child().go()\nlib.Stranger()\n", lib=lib)
    assert r.cost["lib", "Child.step"][0] == 0
    assert ("lib", "Stranger.step") not in r.cost


@pytest.mark.parametrize("body, target", [
    ("def visit(self, k): return getattr(self, 'visit_' + k)()\n    def visit_x(self): pass", "V.visit_x"),
    ("def visit(self, k): return getattr(self, f'visit_{k}')()\n    def visit_x(self): pass", "V.visit_x"),
    ("def _go(self): pass\n    table = {'a': _go}\n    def visit(self, k): self.table[k](self)", "V._go"),
])
def test_dispatch_by_name_and_by_table(build, body, target):
    assert ("lib", target) in build("import lib\nlib.V().visit('x')\n", lib=f"class V:\n    {body}\n").cost


def test_standard_library_callback_is_seen(build):
    lib = "from html.parser import HTMLParser\nclass P(HTMLParser):\n    def handle_data(self, d): pass\n    def mine(self): pass\n"
    r = build("import lib\nlib.P().feed('x')\n", lib=lib)
    assert ("lib", "P.handle_data") in r.cost and ("lib", "P.mine") not in r.cost


def test_known_blind_spot_plugin_name_read_at_run_time(build):
    r = build("import lib\nlib.load(open('x').read())\n", lib={"__init__.py": "import importlib\ndef load(n): return importlib.import_module('lib.' + n)\n", "plug.py": "def f(): pass"})
    assert ("lib.plug", "f") not in r.cost      # documented as a miss in the README


OLD = "import os\n\n\nclass Box:\n    def open(self, name):\n        # comment\n        path = os.path.join('/box', name)\n        return path\n\n\ndef safe():\n    return 1\n"


def diff(body: str, path="lib/__init__.py", heading="") -> str:
    return f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -5,4 +5,5 @@ {heading}\n{body}"


def test_fix_is_mapped_to_the_function_it_changed(tmp_path):
    write(tmp_path / "lib", {"__init__.py": OLD})
    replaced = diff("     def open(self, name):\n         # comment\n-        path = os.path.join('/box', name)\n+        path = safe_join('/box', name)\n         return path\n")
    added = diff("         path = os.path.join('/box', name)\n+        check(path)\n         return path\n", path="src/lib/__init__.py")
    drifted = diff("     def open(self, name):\n         something_else()\n-        never_there(name)\n+        now(name)\n", heading="class Box:")
    for d in (replaced, added, drifted):
        assert changed(d, tmp_path)[0] == {"lib/__init__.py:Box.open"}


def test_fix_that_only_touches_tests_or_comments_gives_nothing(tmp_path):
    write(tmp_path / "lib", {"__init__.py": OLD})
    assert changed(diff("-x\n+y\n", path="tests/test_box.py"), tmp_path)[0] == set()
    assert changed(diff("     def open(self, name):\n-        # comment\n+        # other\n         path = os.path.join('/box', name)\n"), tmp_path)[0] == set()


def record(id, versions=(), events=None, **more):
    a = {"package": {"ecosystem": "PyPI", "name": "Lib"}, "versions": list(versions)}
    if events:
        a["ranges"] = [{"type": "ECOSYSTEM", "events": events}]
    return {"id": id, "summary": id, "affected": [a], **more}


def test_advisories_match_versions_and_aliases_are_joined(tmp_path):
    rows = [record("GHSA-1", ["1.0"], aliases=["CVE-1"]), record("PYSEC-1", ["1.0"], aliases=["CVE-1"], references=[{"url": "https://github.com/o/lib/commit/abcdef1234"}]),
            record("GHSA-2", events=[{"introduced": "0"}, {"fixed": "1.0"}]), record("GHSA-3", events=[{"introduced": "0.9"}, {"fixed": "1.0.1"}]),
            record("GHSA-4", ["1.0"], withdrawn="2024-01-01T00:00:00Z")]
    with zipfile.ZipFile(tmp_path / "db.zip", "w") as z:
        for r in rows:
            z.writestr(r["id"] + ".json", json.dumps(r))
    got = find(tmp_path / "db.zip", {"lib": "1.0"})
    assert [a.id for a in got] == ["GHSA-1", "GHSA-3"]
    assert got[0].commits == ["o/lib@abcdef1234"]


def test_severity_formula():
    # Well-known scores: Heartbleed (7.5) and Shellshock (9.8)
    assert cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == 7.5
    assert cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8


def test_only_declared_packages_count(tmp_path):
    for name, needs in {"shop": ["web>=1", "tool; extra == 'dev'"], "web": ["core[fast]"], "core": ["speed; extra == 'fast'"], "speed": [], "tool": []}.items():
        write(tmp_path / f"{name}-1.dist-info", {"METADATA": f"Name: {name}\nVersion: 1\n" + "".join(f"Requires-Dist: {n}\n" for n in needs)})
    assert needed(tmp_path, "shop") == {"web", "core", "speed"}
    assert set(installed(tmp_path)) == {"shop", "web", "core", "speed", "tool"}


def test_reached_hole_goes_before_a_more_severe_one(build):
    r = build("import lib\nlib.a()\n", lib="def a(): pass\ndef b(): pass\n", spare="def c(): pass\n")
    holes = [Advisory(i, p, "1.0", i, s, named=n) for i, p, s, n in (("B", "lib", 9.8, ["lib:b"]), ("C", "spare", 9.9, ["spare:c"]), ("A", "lib", 3.0, ["lib:a"]), ("U", "lib", 5.0, []))]
    got = rank(holes, {}, r.p, r)
    assert [(f.advisory.id, f.group) for f in got] == [("A", "called"), ("U", "unknown"), ("B", "loaded"), ("C", "unused")]


def test_recording_is_mapped_to_functions(build, tmp_path):
    r = build("import lib\n", lib="def a():\n    pass\n\n\nclass K:\n    @property\n    def p(self): pass\n")
    file = str(tmp_path / "site/lib/__init__.py")
    write(tmp_path / "rec", {"run.1.json": json.dumps({"ran": [], "reached": [[file, 1, "a"], [file, 6, "p"], [file, 1, "<module>"], ["/else/where.py", 1, "x"]]})})
    assert recorded(tmp_path / "rec", r.p) == {("lib", "a"), ("lib", "K.p"), ("lib", "")}


def test_shipped_results_beat_both_simple_orders_and_hide_nothing_that_ran():
    held = totals(demo.recorded()["projects"], "held out")
    assert held["precision"]["reach"] > max(held["precision"]["severity"], held["precision"]["import"])
    assert held["ran_by_group"]["loaded"] == held["ran_by_group"]["unused"] == 0
    assert average_precision([True, False, True]) == pytest.approx((1 + 2 / 3) / 2)


def test_scan_command(build, tmp_path, monkeypatch, capsys):
    build("import lib\nlib.Box().open('x')\n", lib=OLD)
    with zipfile.ZipFile(tmp_path / "osv.zip", "w") as z:
        z.writestr("GHSA-1.json", json.dumps(record("GHSA-1", ["1.0"], references=[{"url": "https://github.com/o/lib/commit/abcdef1234"}])))
    write(tmp_path / "fixes", {"o+lib@abcdef1234.diff": diff("-        path = os.path.join('/box', name)\n+        path = 1\n")})
    monkeypatch.setattr(fetch.urllib.request, "urlopen", lambda *a, **k: pytest.fail("no network in tests"))
    assert cli.main(["scan", str(tmp_path / "app"), "--packages", str(tmp_path / "site"), "--cache", str(tmp_path)]) == 0
    assert "shop > lib:Box.open" in capsys.readouterr().out
    assert cli.main(["scan", str(tmp_path / "none"), "--packages", str(tmp_path / "site")]) == 2


def test_demo_page_is_whole_and_offline(tmp_path):
    text = demo.run(tmp_path / "index.html")
    page = (tmp_path / "index.html").read_text()
    assert "{{" not in page and "https://" not in page and "http://" not in page
    assert text.index("MADE-UP-1") < text.index("MADE-UP-2") < text.index("MADE-UP-3")
