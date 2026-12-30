"""Read Python files without running them: what each function calls, mentions and imports."""
from __future__ import annotations

import ast
import builtins
import warnings
from dataclasses import dataclass, field
from pathlib import Path

BUILTIN = frozenset(dir(builtins))


@dataclass
class Unit:
    """A function, or the top level of a module (name "")."""
    name: str
    owner: str = ""                                     # class it is a method of
    line: int = 0
    calls: set = field(default_factory=set)             # dotted names, called
    mentions: set = field(default_factory=set)          # dotted names, used as a value
    asks: set = field(default_factory=set)              # (receiver class or "", attribute): what the object is, is unknown
    prefixes: set = field(default_factory=set)          # (receiver class or "", start of an attribute name)
    imports: set = field(default_factory=set)
    inner: list = field(default_factory=list)           # functions defined inside


@dataclass
class Module:
    name: str
    path: Path
    units: dict = field(default_factory=dict)
    classes: dict = field(default_factory=dict)         # name -> dotted names of its bases
    names: dict = field(default_factory=dict)           # imported name -> dotted name
    stars: list = field(default_factory=list)
    defined: set = field(default_factory=set)


def dotted(node: ast.AST) -> str | None:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        return ".".join([node.id, *reversed(parts)])
    return None


def read(name: str, path: Path) -> Module:
    """`name` is the module's dotted name. A file that cannot be parsed gives an empty module."""
    m = Module(name, path)
    m.units[""] = Unit("")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(path.read_bytes())
    except (SyntaxError, ValueError, RecursionError):
        return m
    _Reader(m).body(tree.body, m.units[""], "", "", {})
    return m


class _Reader:
    def __init__(self, module: Module):
        self.m = module
        self.package = module.name if module.path.name == "__init__.py" else module.name.rpartition(".")[0]

    # Statements that make names

    def body(self, nodes, unit: Unit, prefix: str, owner: str, local: dict) -> None:
        for n in nodes:
            self.visit(n, unit, prefix, owner, local)

    def visit(self, n: ast.AST, u: Unit, prefix: str, owner: str, local: dict) -> None:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self.function(n, u, prefix, owner, local)
        elif isinstance(n, ast.ClassDef):
            self.klass(n, u, prefix, local)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            self.imported(n, u, local, top=u.name == "")
        elif isinstance(n, ast.If) and "TYPE_CHECKING" in ast.dump(n.test):
            self.body(n.orelse, u, prefix, owner, local)
        elif isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            self.visit(n.value, u, prefix, owner, local)
            made = dotted(n.value.func) if isinstance(n.value, ast.Call) else None
            if u.name:
                local[n.targets[0].id] = ("made", self.full(made, local)) if made and self.full(made, local) else None
            else:
                if not owner:
                    self.m.defined.add(n.targets[0].id)
                same = dotted(n.value) if not owner else None
                if same and self.full(same, local):         # an alias, such as `loads = json.loads`
                    self.m.names.setdefault(n.targets[0].id, self.full(same, local))
        elif isinstance(n, ast.Call):
            self.call(n, u, prefix, owner, local)
        elif isinstance(n, ast.Attribute):
            self.attribute(n, u, prefix, owner, local, called=False)
        elif isinstance(n, ast.Name):
            if isinstance(n.ctx, ast.Store):
                if u.name:
                    local.setdefault(n.id, None)
                else:
                    self.m.defined.add(n.id)
            elif full := self.full(n.id, local):
                u.mentions.add(full)
        elif isinstance(n, ast.Constant):
            if isinstance(n.value, str) and "." in n.value and len(n.value) < 120 and all(p.isidentifier() for p in n.value.split(".")):
                u.mentions.add(n.value)
        elif isinstance(n, ast.arg):
            local[n.arg] = None
            if n.annotation is None:
                return
        else:
            for c in ast.iter_child_nodes(n):
                self.visit(c, u, prefix, owner, local)

    def function(self, n, u: Unit, prefix: str, owner: str, local: dict) -> None:
        name = prefix + n.name
        for d in [*n.decorator_list, *n.args.defaults, *filter(None, n.args.kw_defaults)]:
            self.visit(d, u, prefix, owner, local)
        f = self.m.units.get(name) or Unit(name, owner, min([n.lineno, *(d.lineno for d in n.decorator_list)]))
        self.m.units[name] = f
        inside = {k: v for k, v in local.items() if not (v and v[0] == "in class")}
        args = [*n.args.posonlyargs, *n.args.args, *n.args.kwonlyargs, *filter(None, [n.args.vararg, n.args.kwarg])]
        for a in args:
            inside[a.arg] = None
        if owner and args and not any(isinstance(d, ast.Name) and d.id == "staticmethod" for d in n.decorator_list):
            inside[args[0].arg] = ("self", owner)
        if u.name and not owner:
            u.inner.append(name)
            local[n.name] = ("inner", name)
        elif owner:
            local[n.name] = ("in class", f"{self.m.name}.{name}")
        else:
            self.m.defined.add(n.name)
            if any(dotted(d.func if isinstance(d, ast.Call) else d) not in ("overload", "typing.overload") for d in n.decorator_list):
                u.mentions.add(f"{self.m.name}.{name}")     # a decorator receives the function, and may keep it
        self.body(n.body, f, name + ".", "", inside)

    def klass(self, n: ast.ClassDef, u: Unit, prefix: str, local: dict) -> None:
        name = prefix + n.name
        for d in [*n.decorator_list, *n.keywords, *n.bases]:
            self.visit(d, u, prefix, "", local)
        self.m.classes[name] = [b for b in (self.full(dotted(x) or "", local) for x in n.bases) if b]
        if not prefix:
            self.m.defined.add(n.name)
        else:
            local[n.name] = ("made at", f"{self.m.name}.{name}")
        self.body(n.body, u, name + ".", name, dict(local) if u.name else {**local})

    def imported(self, n, u: Unit, local: dict, top: bool) -> None:
        into = self.m.names if top else None
        def bind(name, target):
            if into is not None:
                into[name] = target
            else:
                local[name] = ("is", target)
        if isinstance(n, ast.Import):
            for a in n.names:
                u.imports.add(a.name)
                bind(a.asname or a.name.split(".")[0], a.name if a.asname else a.name.split(".")[0])
            return
        base = n.module or ""
        if n.level:
            up = self.package.split(".")
            up = up[:len(up) - n.level + 1]
            base = ".".join([*up, *([base] if base else [])])
        u.imports.add(base)
        for a in n.names:
            if a.name == "*":
                self.m.stars.append(base)
            else:
                u.imports.add(f"{base}.{a.name}")
                bind(a.asname or a.name, f"{base}.{a.name}")

    # Uses

    def full(self, name: str, local: dict) -> str | None:
        """Dotted name from the outside, or None when it is a local value of unknown kind."""
        if not name:
            return None
        head, _, rest = name.partition(".")
        if head in local:
            known = local[head]
            if known and known[0] in ("is", "made at", "in class"):
                return known[1] + ("." + rest if rest else "")
            if known and known[0] == "inner" and not rest:
                return f"{self.m.name}.{known[1]}"
            return None
        if head in self.m.names:
            return self.m.names[head] + ("." + rest if rest else "")
        if head in BUILTIN and head not in self.m.defined:
            return None
        return f"{self.m.name}.{name}"

    def call(self, n: ast.Call, u: Unit, prefix, owner, local) -> None:
        f = n.func
        if isinstance(f, ast.Name):
            if full := self.full(f.id, local):
                u.calls.add(full)
            if f.id in ("getattr", "hasattr") and len(n.args) > 1:
                who, what = self.receiver(n.args[0], local), n.args[1]
                if isinstance(what, ast.Constant) and isinstance(what.value, str):
                    u.asks.add((who, what.value))
                elif start := _start(what):
                    u.prefixes.add((who, start))
        elif isinstance(f, ast.Attribute):
            self.attribute(f, u, prefix, owner, local, called=True)
        else:
            self.visit(f, u, prefix, owner, local)
        for a in [*n.args, *n.keywords]:
            self.visit(a, u, prefix, owner, local)

    def receiver(self, node: ast.AST, local: dict) -> str:
        """Dotted class name of an object when it is plain to see, else an empty string."""
        if isinstance(node, ast.Name) and (k := local.get(node.id)):
            if k[0] == "self":
                return f"{self.m.name}.{k[1]}"
            if k[0] == "made":
                return "=" + k[1]               # only if that name turns out to be a class
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "super":
                for k in local.values():
                    if k and k[0] == "self":
                        return f"{self.m.name}.{k[1]}"
            if made := self.full(dotted(node.func) or "", local):
                return "=" + made
        return ""

    def attribute(self, n: ast.Attribute, u: Unit, prefix, owner, local, called: bool) -> None:
        name = dotted(n)
        full = self.full(name, local) if name else None
        if full:
            (u.calls if called else u.mentions).add(full)
            return
        u.asks.add((self.receiver(n.value, local), n.attr))
        self.visit(n.value, u, prefix, owner, local)


def _start(node: ast.AST) -> str:
    """The fixed start of a built name, as in `"visit_" + kind` or f"visit_{kind}"."""
    if isinstance(node, ast.JoinedStr) and node.values and isinstance(node.values[0], ast.Constant):
        return str(node.values[0].value)
    if isinstance(node, ast.BinOp) and isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
        return node.left.value.split("%")[0]
    return ""
