# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import tgcmd  # noqa: E402


def test_parse_aliases_and_help():
    c = tgcmd.Cmds([("status", "s", "Stand"), ("mode", "m", "Modus"), ("hilfe", "h", "Hilfe")], {"/auto": "/mode"})
    assert c.parse("/S@kabot 3") == ("/status", "3")
    assert c.parse("/") == ("/hilfe", "") and c.parse("/start") == ("/hilfe", "")
    assert c.parse("/auto") == ("/mode", "") and c.parse("hallo") == ("", "hallo")
    menu = [m["command"] for m in c.menu()]
    assert menu == ["status", "mode", "hilfe", "s", "m", "h"]
    assert "/status (/s) – Stand" in c.help("X")


def test_duplicate_shortcut_rejected():
    with pytest.raises(ValueError):
        tgcmd.Cmds([("status", "s", "a"), ("suche", "s", "b")])


def test_delete_private_and_group(tmp_path, monkeypatch):
    monkeypatch.setattr(tgcmd, "STATE", tmp_path)
    log = tgcmd.MsgLog("t")
    log.remember(5, 1, "bot"); log.remember(6, 1, "me"); log.remember(7, -100, "bot")
    calls = []
    call = lambda m, **p: calls.append((p["chat_id"], p["message_ids"]))
    tgcmd.handle_delete(call, 1, "bot", 9, log, owner_chat=1)
    assert calls == [(1, [5, 9])] and log.ids(1) == [6] and log.ids(-100) == [7]
    calls.clear()
    tgcmd.handle_delete(call, 1, "all", 9, log, owner_chat=1)           # Privatchat: alles
    assert calls[0] == (1, list(range(1, 10)))
    calls.clear()
    tgcmd.handle_delete(call, -100, "all", 50, log, owner_chat=1)       # Gruppe: nur Gemerktes
    assert calls == [(-100, [7, 50])]


def test_resolve():
    c = tgcmd.Cmds([("status", "s", "x"), ("hilfe", "h", "y")])
    assert c.resolve("/S") == "/status" and c.resolve("/start") == "/hilfe" and c.resolve("/x") == "/x"
