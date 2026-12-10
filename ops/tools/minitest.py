#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Mini-Testlauf ohne pytest (Pis haben kein pytest): python3 ops/tools/minitest.py <test_datei.py>...
Führt test_*-Funktionen aus (Fixtures monkeypatch: setattr/setenv/delenv, tmp_path) und unittest.TestCase-Klassen."""
import importlib.util, inspect, os, sys, tempfile, traceback, unittest
from pathlib import Path


class MonkeyPatch:
    def __init__(self): self._undo = []
    def setattr(self, obj, name, value):
        old = getattr(obj, name); self._undo.append(lambda: setattr(obj, name, old)); setattr(obj, name, value)
    def setenv(self, k, v):
        old = os.environ.get(k); self._undo.append(lambda: os.environ.__setitem__(k, old) if old is not None else os.environ.pop(k, None))
        os.environ[k] = v
    def delenv(self, k, raising=True):
        old = os.environ.pop(k, None); self._undo.append(lambda: old is not None and os.environ.__setitem__(k, old))
    def undo(self):
        while self._undo: self._undo.pop()()


def run(path):
    path = Path(path).resolve()
    sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location(path.stem, path); mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    ok = fail = skip = 0
    for name, fn in inspect.getmembers(mod, inspect.isfunction):
        if not name.startswith("test_") or fn.__module__ != mod.__name__: continue
        mp = MonkeyPatch()
        try:
            fix = {"monkeypatch": lambda: mp, "tmp_path": lambda: Path(tempfile.mkdtemp())}
            fn(*[fix[n]() for n in inspect.signature(fn).parameters if n in fix]); ok += 1
        except unittest.SkipTest:
            skip += 1
        except Exception:
            fail += 1; print(f"FAIL {path.name}::{name}"); traceback.print_exc(limit=3)
        finally:
            mp.undo()
    suite = unittest.defaultTestLoader.loadTestsFromModule(mod)
    if suite.countTestCases():
        r = unittest.TextTestRunner(stream=open(os.devnull, "w")).run(suite)
        for t, tb in r.failures + r.errors: print(f"FAIL {path.name}::{t.id()}\n{tb[-800:]}")
        ok += r.testsRun - len(r.failures) - len(r.errors) - len(r.skipped); fail += len(r.failures) + len(r.errors)
        skip += len(r.skipped)
    print(f"{path.name}: {ok} ok, {fail} fehlgeschlagen" + (f", {skip} übersprungen" if skip else ""))
    return fail


if __name__ == "__main__":
    sys.exit(1 if sum(run(p) for p in sys.argv[1:]) else 0)
