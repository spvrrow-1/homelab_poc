# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Gemeinsame Helfer für Homelab-Projekte (nur Standardbibliothek).

Telegram-Gruppe mit Themen (Forum): Ausgaben landen per topic("<name>") im passenden Thema.
Themen-Zuordnung in ~/.config/homelab/telegram-group.env (GROUP_ID, TOPIC_SYSTEM, TOPIC_SECURITY) –
geschrieben vom Admin-Bot über /hier im jeweiligen Thema. Ohne diese Datei geht alles an den Privatchat
des Besitzers (TELEGRAM_CHAT_ID in telegram.env).

Ein Telegram-Bot je Zweck. Token je Bot nur lokal in ~/.config/homelab/bot-<name>.env (TOKEN=...),
eingetragen mit: bash ~/homelab/ops/tools/setsecret.sh bot <name>
  admin    -> Admin-Bot (Thema System, /hier)
  security -> Security-Bot (Thema Security)
Hostspezifische Werte (Tailscale-IP, SSH-Ziel des zweiten Pis) stehen in ~/.config/homelab/homelab.env,
siehe .env.example im Repo und setting().
"""
import socket
import json, os, sys, urllib.parse, urllib.request
from pathlib import Path

CONF = Path.home() / ".config/homelab"


def load_env(*names):
    for n in names:
        p = CONF / n
        if p.exists():
            for line in p.read_text().splitlines():
                if "=" in line and not line.lstrip().startswith("#"):
                    k, v = line.split("=", 1)
                    os.environ.setdefault(k.strip(), v.strip().strip('"'))


def bot_token(bot):
    p = CONF / f"bot-{bot}.env"
    if p.exists():
        for line in p.read_text().splitlines():
            if line.startswith("TOKEN="):
                return line.split("=", 1)[1].strip()
    return None


def setting(key, default=""):
    """Wert aus der Umgebung oder ~/.config/homelab/homelab.env (Vorlage: .env.example im Repo)."""
    load_env("homelab.env")
    return os.environ.get(key) or default


def chat_id():
    load_env("telegram.env")
    return os.environ.get("TELEGRAM_CHAT_ID")


TOPICS = ("system", "security")
# Themen ohne eigene Zuordnung landen hier (statt im Privatchat), solange die Gruppe eingerichtet ist
TOPIC_FALLBACK = {"security": "system"}
GROUP_ENV = "telegram-group.env"


def _group_conf():
    p = CONF / GROUP_ENV
    d = {}
    if p.exists():
        for line in p.read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                d[k.strip()] = v.strip().strip('"')
    return d


def owner_id():
    """Telegram-User-ID des Besitzers (= ID seines Privatchats). Nur er darf Bots bedienen."""
    return str(chat_id() or "")


def group_id():
    return _group_conf().get("GROUP_ID") or None


def topic(name):
    """(chat_id, message_thread_id) für ein Thema; Fallback: (Privatchat, None)."""
    name = (name or "").lower()
    c = _group_conf()
    gid, tid = c.get("GROUP_ID"), c.get(f"TOPIC_{name.upper()}")
    if gid and tid:
        return gid, int(tid)
    if gid and name in TOPIC_FALLBACK:
        return topic(TOPIC_FALLBACK[name])
    return owner_id() or None, None


def target_kw(name):
    """kwargs für sendMessage & Co.: chat_id + ggf. message_thread_id."""
    cid, tid = topic(name)
    kw = {"chat_id": cid}
    if tid:
        kw["message_thread_id"] = tid
    return kw


def save_topic(name, gid, tid):
    """Schreibt GROUP_ID + TOPIC_<NAME> (Admin-Bot /hier)."""
    c = _group_conf()
    if c.get("GROUP_ID") and c["GROUP_ID"] != str(gid):
        c = {}  # andere Gruppe -> alte Themen-IDs gelten nicht mehr
    c["GROUP_ID"] = str(gid)
    c[f"TOPIC_{name.upper()}"] = str(tid)
    CONF.mkdir(parents=True, exist_ok=True)
    p = CONF / GROUP_ENV
    p.write_text("".join(f"{k}={v}\n" for k, v in sorted(c.items())))
    p.chmod(0o600)


def topic_from_title(title):
    """Themen-Titel (mit/ohne Emoji, beliebige Schreibweise) -> interner Name oder None."""
    t = "".join(ch for ch in (title or "").lower() if ch.isalnum())
    for n in TOPICS:
        if t == n or t.startswith(n) or t.endswith(n):
            return n
    return None


def allowed(msg):
    """True, wenn eine eingehende Nachricht vom Besitzer kommt (Privatchat oder Homelab-Gruppe)."""
    frm = str((msg.get("from") or {}).get("id", ""))
    chat = str((msg.get("chat") or {}).get("id", ""))
    return bool(frm) and frm == owner_id() and chat in {owner_id(), str(group_id() or "")}


def allowed_cb(q):
    """Callback-Query (Knopf) nur vom Besitzer, im Privatchat oder in der Homelab-Gruppe."""
    return allowed({"from": q.get("from"), "chat": (q.get("message") or {}).get("chat")})


def in_home(msg, home_topic):
    """Freitext (ohne /) gilt dem Bot: Privatchat immer, Gruppe nur im eigenen Thema."""
    chat = str((msg.get("chat") or {}).get("id", ""))
    if chat == owner_id():
        return True
    _, tid = topic(home_topic)
    return bool(tid) and msg.get("message_thread_id") == tid


def reply_kw(msg):
    """Antwort-Ziel für eine eingehende Nachricht: gleicher Chat, gleiches Thema."""
    kw = {"chat_id": (msg.get("chat") or {}).get("id")}
    if msg.get("is_topic_message") and msg.get("message_thread_id"):
        kw["message_thread_id"] = msg["message_thread_id"]
    return kw


def command(msg, bot_username, home_topic=None):
    """Befehl ('/status', ohne @bot) aus einer Nachricht, falls er für diesen Bot gedacht ist, sonst None.
    Privatchat: jeder Befehl. Gruppe: /cmd@thisbot immer; /cmd ohne @ nur im eigenen Thema (home_topic)."""
    text = (msg.get("text") or "").strip()
    if not text.startswith("/"):
        return None
    head = text.split()[0]
    cmd, _, at = head.partition("@")
    chat = str((msg.get("chat") or {}).get("id", ""))
    if chat == owner_id():
        return cmd if not at or at.lower() == (bot_username or "").lower() else None
    if at:
        return cmd if at.lower() == (bot_username or "").lower() else None
    if home_topic:
        _, tid = topic(home_topic)
        if tid and msg.get("message_thread_id") == tid:
            return cmd
    return None


def telegram(text, bot, topic_name=None):
    tok = bot_token(bot)
    if topic_name:
        kw = target_kw(topic_name)
        chat, extra = kw.pop("chat_id"), kw
    else:
        chat, extra = chat_id(), {}
    if not (tok and chat):
        print(f"[telegram {bot} aus]\n" + text)
        return False
    for i in range(0, len(text), 3900):  # Telegram-Limit 4096
        data = urllib.parse.urlencode({"chat_id": chat, "text": text[i:i + 3900],
                                       "disable_web_page_preview": "true", **extra}).encode()
        urllib.request.urlopen(f"https://api.telegram.org/bot{tok}/sendMessage", data=data, timeout=20)
    return True


# pi-base: IPv6 zu api.telegram.org brach sporadisch weg (1 von 5 Verbindungen hing 15 s,
# Long-Polls bleiben bis zum Timeout stehen -> Knöpfe „query is too old“). Telegram daher nur über IPv4.
_TG_HOSTS = {"api.telegram.org"}
_orig_getaddrinfo = socket.getaddrinfo


def _getaddrinfo_v4_for_telegram(host, *args, **kw):
    res = _orig_getaddrinfo(host, *args, **kw)
    if host in _TG_HOSTS:
        v4 = [r for r in res if r[0] == socket.AF_INET]
        return v4 or res
    return res


socket.getaddrinfo = _getaddrinfo_v4_for_telegram


def api(token, method, **p):
    """Telegram-Aufruf; dict/list-Werte als JSON."""
    data = urllib.parse.urlencode({k: (json.dumps(v) if isinstance(v, (dict, list)) else v)
                                   for k, v in p.items()}).encode()
    return json.load(urllib.request.urlopen(f"https://api.telegram.org/bot{token}/{method}", data=data, timeout=70))


def username(token, tries=5, wait=10):
    """@-Name des Bots (getMe); None, wenn Telegram nicht erreichbar ist."""
    import time
    for i in range(tries):
        try:
            return api(token, "getMe")["result"]["username"]
        except Exception as e:
            print("getMe", e, flush=True)
            if i < tries - 1:
                time.sleep(wait)
    return None


def set_commands(token, commands, call=None):
    """setMyCommands für Standard-Scope (Privatchat) und alle Gruppen. commands = [(name, beschreibung)].
    -> {scope: ok}"""
    call = call or (lambda m, **p: api(token, m, **p))
    # (name, beschreibung) oder (name, kurz, beschreibung): Kurzformen erscheinen zusätzlich im Menü („= /name“)
    cmds = [{"command": c[0], "description": c[-1][:256]} for c in commands]
    cmds += [{"command": c[1], "description": f"= /{c[0]}"} for c in commands if len(c) == 3 and c[1]]
    out = {}
    for scope in (None, {"type": "all_group_chats"}):
        kw = {"scope": scope} if scope else {}
        try:
            out[(scope or {}).get("type", "default")] = bool(call("setMyCommands", commands=cmds, **kw).get("ok"))
        except Exception as e:
            print("setMyCommands", scope, e, flush=True)
            out[(scope or {}).get("type", "default")] = False
    return out


if __name__ == "__main__":
    # bash: python3 ~/homelab/lib/hl.py send <bot> <thema> <text>
    if len(sys.argv) >= 5 and sys.argv[1] == "send":
        sys.exit(0 if telegram(" ".join(sys.argv[4:]), sys.argv[2], sys.argv[3]) else 1)
    sys.exit("Aufruf: hl.py send <bot> <thema> <text>")
