"""A pytest plugin: record which functions ran while the project's own code was on the call stack."""
import atexit
import json
import os
import sys
import threading
import time

APP = os.path.realpath(os.environ["REACH_APP"]) + os.sep
SITE = os.path.realpath(os.environ["REACH_SITE"]) + os.sep
ran, reached, kind, real, tries = set(), set(), {}, {}, {}
last = time.time()


def sort_of(filename):
    k = kind.get(filename)
    if k is None:
        p = os.path.realpath(filename)
        real[filename] = p
        test = "/tests/" in p or os.path.basename(p).startswith(("test_", "conftest"))
        k = kind[filename] = "test" if test else "app" if p.startswith((APP, SITE + os.path.basename(APP[:-1]) + os.sep)) else "dep" if p.startswith(SITE) else "other"
    return k


def hook(frame, event, arg):
    if event != "call":
        return
    code = frame.f_code
    if code in reached or sort_of(code.co_filename) != "dep":
        return
    ran.add(code)
    n = tries[code] = tries.get(code, 0) + 1
    if n > 200 and n % 32:          # a busy function that is never below the project: look only now and then
        return
    f = frame.f_back
    while f is not None:
        c = f.f_code
        if c in reached or sort_of(c.co_filename) == "app":
            # A function already reached counts only while the project is below it on this stack.
            g = f
            while g is not None and sort_of(g.f_code.co_filename) != "app":
                g = g.f_back
            if g is not None:
                reached.add(code)
            return
        f = f.f_back


def dump():
    row = lambda c: [real[c.co_filename], c.co_firstlineno, c.co_name]
    with open(os.environ["REACH_OUT"] + f".{os.getpid()}.json", "w") as f:
        json.dump({"ran": sorted(map(row, list(ran))), "reached": sorted(map(row, list(reached)))}, f)


def pytest_runtest_logreport(report):
    """Save now and then, so that a run stopped by a time limit still counts."""
    global last
    if time.time() - last > 15:
        dump()
        last = time.time()


def stop():
    sys.setprofile(None)
    threading.setprofile(None)
    dump()


atexit.register(stop)
threading.setprofile(hook)
sys.setprofile(hook)
