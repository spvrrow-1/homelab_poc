# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Parametrisierte Tests ohne pytest (die Pis haben kein pytest).

    @cases("ssh_parse", [("Accepted ...", "ok"), ...])
    def check(line, want): ...

legt im aufrufenden Modul je Fall eine Funktion test_ssh_parse_000, _001, ... an. pytest und ops/tools/minitest.py
sammeln sie wie normale Testfunktionen; ein Fehlschlag nennt die Nummer des Falls.
"""


def cases(name, table):
    table = list(table)
    if not table:
        raise ValueError(f"cases({name!r}): keine Fälle")

    def deco(fn):
        g = fn.__globals__
        for i, c in enumerate(table):
            args = c if isinstance(c, tuple) else (c,)

            def t(_args=args):
                fn(*_args)
            t.__name__ = t.__qualname__ = f"test_{name}_{i:03d}"
            t.__module__ = fn.__module__
            t.__doc__ = f"{name}[{i}]: {args!r}"[:200]
            if t.__name__ in g:
                raise ValueError(f"doppelter Testname {t.__name__}")
            g[t.__name__] = t
        return None
    return deco
