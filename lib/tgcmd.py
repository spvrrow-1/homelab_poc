# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Einheitliche Telegram-Befehle für alle Homelab-Bots (nur Standardbibliothek).

Jeder Bot beschreibt seine Befehle als Liste (name, kurz, beschreibung). Daraus entstehen:
- Kurzformen (/s = /status …), "/" allein, /start und /help zeigen die Hilfe
- das Befehlsmenü beim Tippen von "/" (Name + Kurzform)
- /delete mit „🧹 alles“ / „🤖 nur Bot“ (gemerkte Nachrichten, Telegram löscht nur < 48 h)

Standard für alle Bots: /status (s), /delete (d), /hilfe (h); /mode (m), wo es etwas ein-/auszuschalten gibt.
"""
import sqlite3
import time
from pathlib import Path

STD = [("status", "s", "Stand"), ("delete", "d", "Chat aufräumen"), ("hilfe", "h", "Alle Befehle")]
STATE = Path.home() / ".homelab-state"


class Cmds:
    def __init__(self, items, extra_aliases=None):
        self.items = list(items)
        names = [n for n, _, _ in self.items]
        shorts = [k for _, k, _ in self.items if k]
        if len(set(names + shorts)) != len(names) + len(shorts):
            raise ValueError("Befehl oder Kurzform doppelt")
        self.aliases = {f"/{k}": f"/{n}" for n, k, _ in self.items if k}
        self.aliases.update({"/": "/hilfe", "/start": "/hilfe", "/help": "/hilfe"})
        self.aliases.update(extra_aliases or {})

    def resolve(self, cmd):
        """'/s' -> '/status' (cmd ohne @bot, z. B. aus hl.command)."""
        c = (cmd or "").lower()
        return self.aliases.get(c, c)

    def tuples(self):
        """Für hl.set_commands: (name, kurz, beschreibung)."""
        return self.items

    def parse(self, text):
        """'/S@bot  arg' -> ('/status', 'arg'); kein Befehl -> ('', text)."""
        t = (text or "").strip()
        if not t.startswith("/"):
            return "", t
        head, _, arg = t.partition(" ")
        cmd = head.split("@")[0].lower()
        return self.aliases.get(cmd, cmd), arg.strip()

    def menu(self):
        """setMyCommands: erst alle Befehle, dann die Kurzformen."""
        out = [{"command": n, "description": d[:256]} for n, _, d in self.items]
        out += [{"command": k, "description": f"= /{n}"} for n, k, _ in self.items if k]
        return out

    def help(self, title, footer=""):
        lines = [title, ""] + [f"/{n}" + (f" (/{k})" if k else "") + f" – {d}" for n, k, d in self.items]
        return "\n".join(lines) + (f"\n\n{footer}" if footer else "")


class MsgLog:
    """Merkt Nachrichten-IDs je Chat (Bot und Besitzer) für /delete „nur Bot“ bzw. „alles“."""

    def __init__(self, name):
        STATE.mkdir(parents=True, exist_ok=True)
        self.c = sqlite3.connect(STATE / f"tg-{name}.db", timeout=30, check_same_thread=False)
        self.c.execute("create table if not exists msgs(id int, chat text, ts int, who text, primary key(id, chat))")
        self.c.commit()

    def remember(self, mid, chat, who="bot"):
        if mid and chat:
            self.c.execute("insert or ignore into msgs values(?,?,?,?)", (int(mid), str(chat), int(time.time()), who))
            self.c.commit()

    def ids(self, chat, who=None):
        q = "select id from msgs where chat=?" + (" and who=?" if who else "")
        return [r[0] for r in self.c.execute(q, (str(chat), who) if who else (str(chat),))]

    def forget(self, chat, who=None):
        self.c.execute("delete from msgs where chat=?" + (" and who=?" if who else ""), (str(chat), who) if who else (str(chat),))
        self.c.commit()


def delete_panel():
    return ("🧹 Aufräumen? (geht nur für die letzten 48 h)",
            {"inline_keyboard": [[{"text": "🧹 alles", "callback_data": "del|all"},
                                  {"text": "🤖 nur Bot", "callback_data": "del|bot"},
                                  {"text": "✖", "callback_data": "del|no"}]]})


def delete_ids(call, chat, ids):
    for i in range(0, len(ids), 100):
        try:
            call("deleteMessages", chat_id=chat, message_ids=ids[i:i + 100])
        except Exception as e:
            print("delete", e, flush=True)


def handle_delete(call, chat, arg, panel_mid, log, owner_chat=None):
    """Callback 'del|all|bot|no' vom delete_panel. -> Text für answerCallbackQuery.
    Privatchat: „alles“ = alle Nachrichten der letzten Zeit. Gruppe: nur Gemerktes dieses Bots
    (fremde Themen/Bots bleiben unangetastet)."""
    if arg == "no":
        delete_ids(call, chat, [panel_mid]); return "abgebrochen"
    if arg == "all" and owner_chat and str(chat) == str(owner_chat):
        delete_ids(call, chat, list(range(max(1, panel_mid - 3000), panel_mid + 1)))
        log.forget(chat)
    elif arg == "all":
        delete_ids(call, chat, log.ids(chat) + [panel_mid])
        log.forget(chat)
    else:
        delete_ids(call, chat, log.ids(chat, "bot") + [panel_mid])
        log.forget(chat, "bot")
    return "🧹 aufgeräumt"
