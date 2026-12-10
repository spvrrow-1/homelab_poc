#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Security-Bot (pi-base) – Thema „🛡 Security“ der Homelab-Gruppe. Token: ~/.config/homelab/bot-security.env
(bash ~/homelab/ops/tools/setsecret.sh bot security). Einziger getUpdates-Konsument dieses Tokens; cron+flock startet ihn.

  /status (s)      Stand: Radar, Stumm-Modus, Sentinel, Lab
  /lab (lb)        Übungs-Lab (Logik in lab/labctl.py)
  /sicherheit (si) Sicherheitsbericht jetzt (security/report/report.py als eigener Prozess)
  /radar (r)       CVE-/Patch-Radar: letzte Treffer, 🔄 jetzt prüfen, 📦 Inventar (security/radar.py)
  /alarme (a)      letzte Sentinel-Alarme (~/sentinel-data/sentinel.db, nur lesend)
  /mode (m)        Radar an/aus, Meldungen 1 h stumm (Einbruchsalarme von Sentinel sind nie stumm)
  /delete (d), /hilfe (h)
Knöpfe: generischer Dispatcher nach Präfix (register_callback). Eingebaut: del|, mode|, rd|, lab|.
Sentinel hängt sich ein, sobald security/sentinel/core.py eine Funktion on_callback(q) hat (Präfix „sn:“, Knopf „✅ war ich“).
Gruppe: Befehle ohne @bot nur im eigenen Thema (TOPIC_SECURITY), sonst /befehl@bot; Privatchat alles. Nur der Besitzer.
"""
import importlib.util, sqlite3, subprocess, sys, threading, time, traceback, urllib.error
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "lib"))
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "lab"))
import hl  # noqa: E402
import tgcmd  # noqa: E402
import radar  # noqa: E402
import labctl as labmod  # noqa: E402

BOT_NAME = "security"
TOKEN = hl.bot_token(BOT_NAME)
BOT_USER = ""
HOME = "security"
SENTINEL_DB = Path.home() / "sentinel-data" / "sentinel.db"
REPORT = str(ROOT / "security" / "report" / "report.py")
MUTE_S = 3600

CMDS = tgcmd.Cmds([("status", "s", "Stand"), labmod.COMMAND, ("sicherheit", "si", "Sicherheitsbericht jetzt"),
                   ("radar", "r", "CVE-/Patch-Radar"), ("alarme", "a", "Letzte Einbruchsalarme"),
                   ("mode", "m", "Radar an/aus, 1 h stumm"), ("delete", "d", "Chat aufräumen"),
                   ("hilfe", "h", "Alle Befehle")],
                  {"/alarm": "/alarme", "/cve": "/radar"})
HELP = CMDS.help("🛡 Security", "Einbruchsalarme (Sentinel) kommen immer, auch wenn stumm.")


# ---------- Telegram ----------
def call(method, **p):
    return hl.api(TOKEN, method, **p)


_LOG, _LOG_LOCK = None, threading.Lock()


def msglog():
    global _LOG
    with _LOG_LOCK:
        _LOG = _LOG or tgcmd.MsgLog(BOT_NAME)
        return _LOG


def remember(mid, chat, who="bot"):
    try:
        log = msglog()
        with _LOG_LOCK:
            log.remember(mid, chat, who)
    except Exception as e:
        print("msglog", e, flush=True)


def send(to, text, kb=None):
    kw = dict(to)
    if kb:
        kw["reply_markup"] = kb
    try:
        r = call("sendMessage", text=text[:4000], disable_web_page_preview="true", **kw)
    except Exception as e:
        print("send", type(e).__name__, str(e)[:120], flush=True)
        return None
    res = (r or {}).get("result") or {}
    remember(res.get("message_id"), (res.get("chat") or {}).get("id") or kw.get("chat_id"))
    return res.get("message_id")


def edit(chat, mid, text, kb=None):
    """-> 'ok' | 'same' | 'gone'"""
    try:
        call("editMessageText", chat_id=chat, message_id=mid, text=text[:4000], disable_web_page_preview="true",
             reply_markup=kb or {"inline_keyboard": []})
        return "ok"
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        if "not modified" in body:
            return "same"
        return "gone" if ("not found" in body or "can't be edited" in body) else "error"
    except Exception:
        return "error"


# ---------- Knöpfe: Dispatcher nach Präfix ----------
class UI:
    """Antwort-Helfer für einen Knopf-Druck (Callback-Query q)."""

    def __init__(self, q):
        self.q, self.m = q, q.get("message") or {}
        self.answered = False

    def answer(self, text=None):
        if self.answered:
            return
        self.answered = True
        try:
            call("answerCallbackQuery", callback_query_id=self.q["id"], **({"text": text[:190]} if text else {}))
        except Exception:
            pass

    def show(self, text, kb=None):
        """Dieselbe Nachricht bearbeiten; ist sie weg, neu senden."""
        if edit(self.m["chat"]["id"], self.m["message_id"], text, kb) == "gone":
            send(hl.reply_kw(self.m), text, kb)

    def send(self, text, kb=None):
        return send(hl.reply_kw(self.m), text, kb)


CALLBACKS = []   # [(präfix, handler(q, ui))]


def register_callback(prefix, fn):
    CALLBACKS[:] = [(p, f) for p, f in CALLBACKS if p != prefix] + [(prefix, fn)]
    CALLBACKS.sort(key=lambda x: -len(x[0]))


def dispatch(q):
    """Knopf an den passenden Handler. Nur der Besitzer. -> True, wenn ein Handler zuständig war."""
    ui = UI(q)
    if not hl.allowed_cb(q):
        ui.answer()
        return False
    data = q.get("data") or ""
    for prefix, fn in CALLBACKS:
        if data.startswith(prefix):
            try:
                fn(q, ui)
            except Exception as e:
                traceback.print_exc()
                ui.answer(f"Fehler: {type(e).__name__}")
            ui.answer()
            return True
    ui.answer()
    return False


def cb_delete(q, ui):
    ui.answer(tgcmd.handle_delete(call, ui.m["chat"]["id"], (q.get("data") or "").split("|")[1], ui.m["message_id"],
                                  msglog(), owner_chat=hl.owner_id()))


def cb_lab(q, ui):
    ui.answer("…")
    ui.show(*labmod.callback(q["data"], lambda text, kb: ui.show(text, kb)))


def cb_mode(q, ui):
    act = (q.get("data") or "").split("|")[1]
    if act in ("on", "off"):
        radar.set_mode(radar=act == "on")
    elif act == "mute":
        radar.set_mode(mute_until=int(time.time()) + MUTE_S)
    elif act == "loud":
        radar.set_mode(mute_until=0)
    ui.answer("gespeichert")
    ui.show(*mode_panel())


_RADAR_BUSY = threading.Lock()


def cb_radar(q, ui):
    act = (q.get("data") or "").split("|")[1]
    if act == "inv":
        ui.answer()
        ui.send(radar.inventory_text())
        return
    if act == "run":
        if not _RADAR_BUSY.acquire(blocking=False):
            ui.answer("läuft schon"); return
        ui.answer("🛰 läuft …")
        ui.show("🛰 Radar läuft … (1–3 Min)")

        def job():
            try:
                res = radar.run(manual=True)
                text = radar.summary_line(res) + "\n\n" + radar.radar_text()
            except Exception as e:
                traceback.print_exc()
                text = f"❌ Radar: {type(e).__name__}"
            finally:
                _RADAR_BUSY.release()
            ui.show(text, RADAR_KB)
        threading.Thread(target=job, daemon=True).start()
        return
    ui.answer()
    ui.show(radar.radar_text(), RADAR_KB)


_SENTINEL = {}


def sentinel_mod():
    """security/sentinel/core.py laden, falls vorhanden (eigener Bereich, hier nur benutzt)."""
    if "mod" not in _SENTINEL:
        p = ROOT / "security" / "sentinel" / "core.py"
        mod = None
        if p.exists():
            try:
                spec = importlib.util.spec_from_file_location("sentinel_core", p)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
            except Exception as e:
                print("sentinel", type(e).__name__, e, flush=True)
                mod = None
        _SENTINEL["mod"] = mod if mod is not None and hasattr(mod, "on_callback") else None
    return _SENTINEL["mod"]


def cb_sentinel(q, ui):
    mod = sentinel_mod()
    if not mod:
        ui.answer("Sentinel fehlt"); return
    r = mod.on_callback(q)
    ui.answer(r or "?")
    if r and r.startswith("✅"):
        ui.show((ui.m.get("text") or "") + "\n" + r)


register_callback("del|", cb_delete)
register_callback("lab|", cb_lab)
register_callback("mode|", cb_mode)
register_callback("rd|", cb_radar)
register_callback("sn:", cb_sentinel)


# ---------- Texte ----------
RADAR_KB = {"inline_keyboard": [[{"text": "🔄", "callback_data": "rd|run"}, {"text": "📦", "callback_data": "rd|inv"},
                                 {"text": "↻", "callback_data": "rd|show"}]]}


def mode_panel(now=None):
    m = radar.mode()
    mute = radar.muted(now)
    until = time.strftime("%H:%M", time.localtime(m["mute_until"])) if mute else ""
    t = (f"⚙️ Radar: {'an (07:23 / 19:23)' if m['radar'] else 'aus'}\n"
         f"{'🔕 stumm bis ' + until if mute else '🔔 Meldungen laut'}\n"
         "Einbruchsalarme kommen immer.")
    dot = lambda yes, s: ("● " if yes else "") + s
    kb = {"inline_keyboard": [[{"text": dot(m["radar"], "🛰 an"), "callback_data": "mode|on"},
                               {"text": dot(not m["radar"], "🛰 aus"), "callback_data": "mode|off"}],
                              [{"text": dot(mute, "🔕 1 h"), "callback_data": "mode|mute"},
                               {"text": dot(not mute, "🔔 laut"), "callback_data": "mode|loud"}]]}
    return t, kb


def sentinel_rows(path=None, limit=10):
    """-> None (keine DB) oder [(ts, host, sev, text, wiederholungen)] neueste zuerst."""
    path = Path(path or SENTINEL_DB)
    if not path.exists():
        return None
    try:
        c = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
        rep = "repeats" if "repeats" in {r[1] for r in c.execute("pragma table_info(alerts)")} else "0"
        rows = c.execute(f"select ts, host, sev, text, coalesce({rep}, 0) from alerts order by ts desc limit ?",
                         (limit,)).fetchall()
        c.close()
        return rows
    except sqlite3.Error as e:
        print("sentinel db", e, flush=True)
        return []


def alarme_text(path=None):
    rows = sentinel_rows(path)
    if rows is None:
        return "🚨 Sentinel noch nicht eingerichtet (keine Alarm-Datenbank)."
    if not rows:
        return "🚨 Keine Sentinel-Alarme."
    lines = [f"🚨 Letzte {len(rows)} Alarme"]
    for ts, host, sev, text, rep in rows:
        lines.append(f"{time.strftime('%d.%m. %H:%M', time.localtime(ts or 0))} {sev or '🚨'} {host or '?'}: "
                     f"{(text or '').splitlines()[0][:140] if text else ''}" + (f" (+{rep}×)" if rep else ""))
    return "\n".join(lines)


def sentinel_line(path=None, now=None):
    rows = sentinel_rows(path, limit=500)
    if rows is None:
        return "🚨 Sentinel: nicht eingerichtet"
    now = now or time.time()
    n24 = sum(1 for r in rows if (r[0] or 0) >= now - 86400)
    n7 = sum(1 for r in rows if (r[0] or 0) >= now - 7 * 86400)
    last = f" · letzter {time.strftime('%d.%m. %H:%M', time.localtime(rows[0][0]))}" if rows else ""
    return f"🚨 Sentinel: {n24} Alarme 24 h · {n7} in 7 T{last}"


def lab_line():
    try:
        r = labmod.running()
    except Exception:
        return "🧪 Lab: ?"
    if not r:
        return "🧪 Lab: aus"
    return "🧪 Lab: läuft · " + labmod.left_text(labmod.started_at(), time.time())


def status_text():
    return "\n".join([f"🛡 Security · {time.strftime('%d.%m. %H:%M')}", radar.status_text(), sentinel_line(), lab_line(),
                      "📋 Sicherheitsbericht: So 18:00 (/sicherheit)"])


def start_security(to, popen=subprocess.Popen):
    """Bericht als eigener Prozess; security/report/report.py sendet selbst über diesen Bot in denselben Chat."""
    log = Path.home() / "secreport-data" / "report.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    args = ["python3", REPORT, "send", str(to.get("chat_id")), str(to.get("message_thread_id") or "")]
    with open(log, "a") as f:
        popen(args, stdout=f, stderr=subprocess.STDOUT, start_new_session=True)
    return "🛡 Bericht wird erstellt …"


# ---------- Nachrichten ----------
def home_topic():
    """Eigenes Thema nur bei expliziter Zuordnung – sonst würde der Fallback (System) die Befehle des Admin-Bots kapern."""
    return HOME if hl._group_conf().get("TOPIC_SECURITY") else None


def on_message(msg):
    """-> (text, keyboard|None) oder None (nicht für diesen Bot). Seiteneffekte (Bericht) über HANDLERS."""
    if not hl.allowed(msg):
        return None
    cmd = hl.command(msg, BOT_USER, home_topic())
    if cmd is None:
        return None
    remember(msg.get("message_id"), (msg.get("chat") or {}).get("id"), "me")
    c = CMDS.resolve(cmd)
    to = hl.reply_kw(msg)
    if c == "/status":
        return status_text(), None
    if c == "/lab":
        return labmod.menu()
    if c == "/sicherheit":
        return start_security(to), None
    if c == "/radar":
        return radar.radar_text(), RADAR_KB
    if c == "/alarme":
        return alarme_text(), None
    if c == "/mode":
        return mode_panel()
    if c == "/delete":
        return tgcmd.delete_panel()
    return HELP, None   # /hilfe, /, /start und Unbekanntes


# ---------- Hintergrund: offene Radar-Treffer senden (nach Stumm-Ende) ----------
def pending_loop(sleep=time.sleep):
    c = radar.db()
    while True:
        try:
            radar.deliver_pending(c)
        except Exception as e:
            print("pending", type(e).__name__, e, flush=True)
        sleep(60)


# ---------- Start ----------
def main():
    global BOT_USER
    if not TOKEN or not hl.owner_id():
        sys.exit("Token (bot-security.env) oder Chat-ID fehlt")
    BOT_USER = hl.username(TOKEN) or ""
    print(f"start @{BOT_USER} Befehle:", hl.set_commands(TOKEN, CMDS.tuples(), call=call),
          "Thema:", "zugeordnet" if home_topic() else "fehlt (/hier im Thema)", flush=True)
    c = radar.db()
    if not radar.kv_get(c, "ready_sent"):
        if send(hl.target_kw("security"), "🛡 Security-Bot bereit. /hilfe zeigt alle Befehle."):
            radar.kv_set(c, "ready_sent", True)
    threading.Thread(target=pending_loop, daemon=True).start()
    off = 0
    while True:
        try:
            ups = call("getUpdates", offset=off, timeout=50,
                       allowed_updates=["message", "callback_query"]).get("result", [])
        except Exception as e:
            print("getUpdates", type(e).__name__, str(e)[:80], flush=True)
            time.sleep(30 if "409" in str(e) else 3)   # Netz-Wackler: schnell neu, sonst reagieren Knöpfe träge
            continue
        for u in ups:
            off = u["update_id"] + 1
            try:
                if "callback_query" in u:
                    dispatch(u["callback_query"])
                elif "message" in u:
                    r = on_message(u["message"])
                    if r:
                        send(hl.reply_kw(u["message"]), r[0], r[1])
            except Exception as e:
                traceback.print_exc()
                print("Fehler:", e, flush=True)


if __name__ == "__main__":
    main()
