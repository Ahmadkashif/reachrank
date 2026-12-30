"""Follow calls from the project's own code into its packages, and keep the path that needs the fewest guesses."""
from __future__ import annotations

import heapq
import importlib
import sys
from collections import defaultdict
from pathlib import Path

from .code import Module, read

# Python itself calls these on any object placed in its import machinery.
HOOKS = ("find_spec", "find_module", "load_module", "create_module", "exec_module", "get_code", "is_package")
SKIP = {"tests", "test", "testing", "__pycache__", "node_modules"}


def files(root: Path, tests: bool = False):
    """(module name, path) of each Python file under a folder that is on the import path."""
    for p in sorted(Path(root).rglob("*.py")):
        parts = p.relative_to(root).parts
        if not tests and (SKIP & set(parts[:-1]) or parts[-1].startswith(("test_", "conftest"))):
            continue
        if all(x.isidentifier() for x in [*parts[:-1], parts[-1][:-3]]):
            yield ".".join(parts[:-1] if parts[-1] == "__init__.py" else [*parts[:-1], parts[-1][:-3]]), p


class Project:
    """The project's own packages, and everything installed next to it."""

    def __init__(self, own: list[Path], site: Path):
        self.site, self.where, self.own = Path(site), {}, set()
        self.where.update(files(site, tests=True))
        for folder in own:
            root = folder.parent if (folder / "__init__.py").exists() else folder
            for name, path in files(root):
                if folder in path.parents:
                    self.where[name] = path
                    self.own.add(name)
        tops = {n.split(".")[0] for n in self.own}
        self.where = {n: p for n, p in self.where.items() if n in self.own or n.split(".")[0] not in tops}
        self.cache: dict[str, Module] = {}

    def module(self, name: str) -> Module | None:
        if name not in self.where:
            return None
        if name not in self.cache:
            self.cache[name] = read(name, self.where[name])
        return self.cache[name]

    def bundled(self, name: str) -> str:
        """`pkg_resources.extern.packaging` is really `pkg_resources._vendor.packaging`, by an import hook."""
        head, _, rest = name.partition(".extern.")
        return f"{head}._vendor.{rest}" if rest and f"{head}._vendor.{rest.split('.')[0]}" in self.where else name

    def find(self, dotted: str, depth: int = 0) -> tuple[str, str, str] | None:
        """What a dotted name is: ("module" | "function" | "class" | "value", module, name inside it)."""
        if depth > 12:
            return None
        parts = (dotted := self.bundled(dotted)).split(".")
        for cut in range(len(parts), 0, -1):
            name = ".".join(parts[:cut])
            if name not in self.where:
                continue
            rest = parts[cut:]
            if not rest:
                up, _, last = name.rpartition(".")      # `from slugify import slugify` may mean the function
                if up in self.where and depth < 3:
                    m = self.module(up)
                    if last in m.units or last in m.classes:
                        return ("function" if last in m.units else "class"), up, last
                    if (m.names.get(last) not in (None, dotted)):
                        return self.find(m.names[last], depth + 1)
                    for star in m.stars:
                        if star in self.where and last in self.module(star).defined:
                            return self.find(f"{star}.{last}", depth + 1)
                return "module", name, ""
            m, inside = self.module(name), ".".join(rest)
            if inside in m.units:
                return "function", name, inside
            if inside in m.classes:
                return "class", name, inside
            if rest[0] in m.names and m.names[rest[0]] != dotted:
                return self.find(".".join([m.names[rest[0]], *rest[1:]]), depth + 1)
            if len(rest) > 1 and rest[0] in m.classes:
                return "attribute", f"{name}.{rest[0]}", rest[1]
            for star in m.stars:
                if star in self.where and rest[0] not in m.defined and (got := self.find(".".join([star, *rest]), depth + 1)):
                    return got
            return "value", name, inside
        return None


class Reach:
    """Costs are (guesses, steps). A guess is a call whose target is matched by name only, or a function used as a value."""

    def __init__(self, project: Project):
        self.p = project
        self.cost: dict[tuple[str, str], tuple[int, int]] = {}      # (module, function) -> cost
        self.parent: dict[tuple[str, str], tuple] = {}
        self.live: dict[tuple[str, str], tuple] = {}                # class -> (cost, who used it)
        self.methods = defaultdict(list)                            # method name -> live classes that have it
        self.wanted: dict[str, tuple] = {}                          # attribute name -> (cost, who asked)
        self.wanted_in = defaultdict(dict)                          # class family -> attribute name -> (cost, who)
        self.starts, self.family_of = {}, {}
        self.children = defaultdict(list)                           # class -> loaded classes that name it as a base
        self.all_children = {}                                      # classes asked for `__subclasses__`
        self.queue, self.n = [], 0
        for name in sorted(project.own):
            m = project.module(name)
            for u in m.units:
                self.push((0, 0), "unit", (name, u), None)
            for c in m.classes:
                self.push((0, 0), "class", (name, c), None)
        for h in HOOKS:
            self.push((1, 1), "ask_any", h, None)
        while self.queue:
            cost, _, kind, item, who = heapq.heappop(self.queue)
            getattr(self, "do_" + kind)(cost, item, who)

    def push(self, cost, kind, item, who) -> None:
        self.n += 1
        heapq.heappush(self.queue, (cost, self.n, kind, item, who))

    # Events

    def do_unit(self, cost, key, who) -> None:
        if key in self.cost:
            return
        name, unit = key
        m = self.p.module(name)
        self.cost[key], self.parent[key] = cost, who
        near, guess = (cost[0], cost[1] + 1), (cost[0] + 1, cost[1] + 1)
        if ("" != unit) and (name, "") not in self.cost:
            self.load(name, cost, who)
        elif unit == "" and "." in name:
            self.load(name.rpartition(".")[0], cost, who)
        u = m.units[unit]
        if unit == "":
            for cls, bases in m.classes.items():
                for b in bases:
                    if (got := self.p.find(b)) and got[0] == "class":
                        self.children[got[1:]].append((name, cls))
                        if got[1:] in self.all_children:
                            c, w = self.all_children[got[1:]]
                            self.push(max(c, cost), "class", (name, cls), w)
        for i in sorted(u.imports):
            self.load(i, near, key)
        for i in u.inner:
            self.push(near, "unit", (name, i), key)
        for d in sorted(u.calls):
            self.use(d, near, near, key)
        for d in sorted(u.mentions):
            self.use(d, guess, guess, key)
        for who_, attr in sorted(u.asks):
            self.ask(who_, attr, near, guess, key)
        for who_, start in sorted(u.prefixes):
            self.push(guess, "start", (who_, start), key)

    def load(self, name, cost, who) -> None:
        real = self.p.bundled(name)
        if real != name:
            self.push(cost, "unit", (name.partition(".extern.")[0] + ".extern", ""), who)
        name = real
        while name and name not in self.p.where:
            name = name.rpartition(".")[0]
        if name and (name, "") not in self.cost:
            self.push(cost, "unit", (name, ""), who)

    def use(self, dotted, cost, value_cost, who) -> None:
        got = self.p.find(dotted)
        if not got:
            return
        kind, a, b = got
        if kind == "module":
            self.load(a, cost, who)
        elif kind == "function":
            self.push(cost, "unit", (a, b), who)
            cls = b.rpartition(".")[0]
            if cls in self.p.module(a).classes:             # `Part.from_field(...)` may build a Part
                self.push(cost, "class", (a, cls), who)
        elif kind == "class":
            self.push(cost, "class", (a, b), who)
        elif kind == "attribute" and b == "__subclasses__":
            top = tuple(a.rsplit(".", 1))
            self.all_children.setdefault(top, (value_cost, who))
            for c in self.children[top]:
                self.push(value_cost, "class", c, who)
        elif kind == "attribute":
            self.push(cost, "class", tuple(a.rsplit(".", 1)), who)
            self.ask(a, b, cost, value_cost, who)
        elif "." in b:          # an attribute of a module-level value, such as `session.get`
            self.ask("", b.rpartition(".")[2], cost, (value_cost[0] + (cost == value_cost), value_cost[1]), who)

    def do_class(self, cost, key, who) -> None:
        if key in self.live:
            return
        name, cls = key
        m = self.p.module(name)
        self.live[key] = (cost, who)
        if (name, "") not in self.cost:
            self.load(name, cost, who)
        near = (cost[0], cost[1] + 1)
        outside = set()
        for b in m.classes[cls]:
            got = self.p.find(b)
            if got and got[0] == "class":
                self.push(cost, "class", got[1:], who)
                self.join(key, got[1:])
            else:
                outside |= standard_names(b)
        family = self.root(key)
        prefix = cls + "."
        for u in m.units:
            if not u.startswith(prefix) or "." in u[len(prefix):]:
                continue
            meth = u[len(prefix):]
            self.methods[meth].append(key)
            if meth.startswith("__") and meth.endswith("__"):
                self.push(near, "unit", (name, u), who)
            elif meth in outside:                       # the standard library calls it
                self.push((near[0] + 1, near[1]), "unit", (name, u), who)
            if meth in self.wanted:
                c, w = self.wanted[meth]
                self.push(max(c, cost), "unit", (name, u), w)
            for start, (c, w) in self.starts.items():
                if meth.startswith(start[1]) and (not start[0] or self.root(start[0]) == family):
                    self.push(max(c, cost), "unit", (name, u), w)
        for attr, (c, w) in list(self.wanted_in[family].items()):
            if prefix + attr in m.units:
                self.push(max(c, cost), "unit", (name, prefix + attr), w)

    def ask(self, receiver, attr, near, guess, who) -> None:
        exact = receiver.startswith("=")
        got = self.p.find(receiver.lstrip("=")) if receiver else None
        if got and got[0] == "class":
            self.push(near, "ask_in", (got[1:], attr), who)
        elif not (exact and got is None):               # a value from the standard library cannot lead into a package
            self.push(guess, "ask_any", attr, who)

    def do_ask_any(self, cost, attr, who) -> None:
        if attr not in self.wanted:
            self.wanted[attr] = (cost, who)
            for name, cls in self.methods[attr]:
                self.push(cost, "unit", (name, f"{cls}.{attr}"), who)

    def do_ask_in(self, cost, item, who) -> None:
        key, attr = item
        family = self.root(key)
        if attr in self.wanted_in[family]:
            return
        self.wanted_in[family][attr] = (cost, who)
        for k in self.methods[attr]:
            if self.root(k) == family:
                self.push(cost, "unit", (k[0], f"{k[1]}.{attr}"), who)

    def do_start(self, cost, item, who) -> None:
        receiver, start = item
        got = self.p.find(receiver.lstrip("=")) if receiver else None
        key = (got[1:] if got and got[0] == "class" else None, start)
        if key in self.starts:
            return
        self.starts[key] = (cost, who)
        for meth in list(self.methods):
            if meth.startswith(start):
                for name, cls in self.methods[meth]:
                    if not key[0] or self.root(key[0]) == self.root((name, cls)):
                        self.push(cost, "unit", (name, f"{cls}.{meth}"), who)

    # Classes related by inheritance share a family, because a call on one may land in another.

    def root(self, key):
        while (up := self.family_of.get(key, key)) != key:
            key = up
        return key

    def join(self, a, b) -> None:
        a, b = self.root(a), self.root(b)
        if a != b:
            self.family_of[a] = b
            for attr, v in self.wanted_in.pop(a, {}).items():
                old = self.wanted_in[b].get(attr)
                if old is None:
                    self.push(v[0], "ask_in", (b, attr), v[1])
            for attr, v in list(self.wanted_in[b].items()):
                for k in self.methods[attr]:
                    if self.root(k) == b:
                        self.push(v[0], "unit", (k[0], f"{k[1]}.{attr}"), v[1])

    def path(self, key) -> list[tuple[str, str]]:
        out, seen = [], set()
        while key and key not in seen:
            seen.add(key)
            out.append(key)
            key = self.parent.get(key)
        return out[::-1]


_standard: dict[str, frozenset] = {}


def standard_names(dotted: str) -> frozenset:
    """Attributes of a standard library class, so that methods which override them can be seen."""
    dotted = dotted.rpartition("six.moves.")[2]
    if dotted not in _standard:
        module, _, cls = dotted.rpartition(".")
        names = frozenset()
        if module.split(".")[0] in sys.stdlib_module_names - {"antigravity", "this", "__main__", "idlelib", "test"}:
            try:
                names = frozenset(dir(getattr(importlib.import_module(module), cls))) - frozenset(dir(object))
            except (ImportError, AttributeError):
                pass
        _standard[dotted] = names
    return _standard[dotted]
