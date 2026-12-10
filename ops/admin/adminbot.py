#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Admin-Bot – Homelab-Steuerung vom Handy (läuft auf pi-base). Antwortet NUR dem Besitzer (Privatchat + Gruppe, Thema System).

  /delete   Chat aufräumen (nur Bot oder alles). Kurzformen siehe /hilfe
  /status   beide Pis (Temperatur, Last, RAM, Platte, Container, Bots)
  /actions  je Pi: Neustart, Herunterfahren, Dienst neu starten/Logs (immer mit Bestätigung);
            alte Namen /pis und /dienste führen hierher
  /live     eine Nachricht, alle 10 s aktualisiert (Temp+Trend, throttled, CPU, RAM, SSD, Uptime,
            Container/Bots); ⏹ Stopp, 🐢 60 s; endet nach 10 Min; nur ein Lauf gleichzeitig
  /hier     im Gruppen-Thema: Thema zuordnen (Titel oder /hier <name>)
  /themen   Zuordnung anzeigen (inkl. Thread-ID für Uptime Kuma)
  /lab      Übungs-Lab (Logik in lab/labctl.py; auch im Thema Security)
  /sicherheit  Sicherheitsbericht jetzt (Logik in security/report/, läuft als eigener Prozess; auch im Thema Security)
            Mit Security-Bot (bot-security.env): beide nur noch als Alias mit Verweis dorthin, nicht im Menü.
Alles läuft über ops/admin/agent.sh (Whitelist): pi-base lokal, pi-services per SSH (Forced Command).
Token: ~/.config/homelab/bot-admin.env (bash ~/homelab/ops/tools/setsecret.sh bot admin).
"""
import json, subprocess, sys, threading, time, urllib.parse, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "lib"))
import hl  # noqa: E402
import tgcmd  # noqa: E402
sys.path.insert(0, str(ROOT / "lab"))
import labctl as labmod  # noqa: E402
from hl import bot_token  # noqa: E402

AGENT = str(ROOT / "ops" / "admin" / "agent.sh")
HOSTS = {"pi-base": None, "pi-services": hl.setting("PI_SERVICES_SSH", "pi@pi-services")}
KEY = str(Path.home() / ".ssh/admin_pi_services")
LABEL = {"reboot": "neu starten", "poweroff": "herunterfahren", "restart": "Neustart", "logs": "Logs"}


def run(host, *args):
    """Führt agent.sh auf dem Host aus. -> (rc, ausgabe)"""
    if host not in HOSTS:
        return 2, f"Host {host} unbekannt"
    if HOSTS[host] is None:
        cmd = ["bash", AGENT, *args]
    else:
        cmd = ["ssh", "-i", KEY, "-o", "ConnectTimeout=10", "-o", "BatchMode=yes",
               "-o", "StrictHostKeyChecking=accept-new", HOSTS[host], " ".join(args)]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    except (subprocess.TimeoutExpired, OSError):
        return 255, f"⚠️ {host} nicht erreichbar"
    out = (p.stdout + p.stderr).strip()
    if p.returncode == 255 and HOSTS[host]:
        return 255, f"⚠️ {host} nicht erreichbar"
    return p.returncode, out or "(keine Ausgabe)"


def services(status_out):
    """Dienstnamen aus der agent.sh-status-Ausgabe."""
    names = []
    for line in status_out.splitlines():
        if line.startswith("docker:"):
            for part in line[7:].split(" · "):
                if part.strip():
                    names.append(part.split()[0])
        elif line.startswith("bot:"):
            names.append(line.split()[1])
    return names


def kb(rows):
    return {"inline_keyboard": [[{"text": t, "callback_data": d} for t, d in row] for row in rows]}


MAIN = kb([[("📊 Status", "m|status"), ("⚙️ Aktionen", "m|actions"), ("📈 Live", "m|live")]])
ICON = {"pi-base": "🖥", "pi-services": "🏠"}


def status_text():
    return "\n\n".join(f"{ICON.get(h, '🖥')} {h}\n" + run(h, "status")[1] for h in HOSTS)


def actions_menu():
    text = ("⚙️ Aktionen\n" + " · ".join(f"{ICON[h]} {h}" for h in HOSTS) +
            "\n🔄 Neustart · ⏻ Herunterfahren · 🔁 Dienst neu starten")
    return text, kb([[(f"{ICON[h]} 🔄", f"a|reboot|{h}|"), (f"{ICON[h]} ⏻", f"a|poweroff|{h}|"),
                      (f"{ICON[h]} 🔁", f"s|{h}")] for h in HOSTS])


BACK = ("❌ Abbrechen", "m|actions")


def handle_callback(data):
    """Callback -> (text, keyboard|None). Formate: m|<menü>, s|<host> (Dienste), v|<host>|<dienst>,
    a|<aktion>|<host>|<arg> (Bestätigung erfragen), c|<aktion>|<host>|<arg> (ausführen)."""
    p = data.split("|")
    kind = p[0]
    if kind == "m":
        if p[1] == "status":
            return status_text(), MAIN
        if p[1] in ("actions", "pis", "dienste"):   # pis/dienste: Knöpfe älterer Nachrichten
            return actions_menu()
        return HELP, MAIN
    host = p[1] if kind in ("s", "v") else (p[2] if len(p) > 2 else "")
    if host not in HOSTS:
        return f"Host {host or '?'} unbekannt", MAIN
    if kind == "s":
        names = services(run(host, "status")[1])
        if not names:
            return f"Keine Dienste auf {host} gefunden (oder nicht erreichbar).", kb([[BACK]])
        return f"🔁 Dienst auf {ICON[host]} {host}:", kb([[(n, f"v|{host}|{n}")] for n in names] + [[BACK]])
    if kind == "v":
        svc = p[2]
        return f"{svc} auf {ICON[host]} {host}:", kb([[("🔁 Neustart", f"a|restart|{host}|{svc}"),
                                                     ("📜 Logs", f"c|logs|{host}|{svc}")], [BACK]])
    act, arg = p[1], (p[3] if len(p) > 3 else "")
    if act not in LABEL:
        return "Aktion unbekannt", MAIN
    if kind == "a":
        if act == "restart":
            if not arg:
                return "Dienst fehlt", MAIN
            q = f"🔁 {arg} auf {ICON[host]} {host} neu starten?"
        elif act == "poweroff":
            q = f"⏻ {ICON[host]} {host} herunterfahren?\n⚠️ Danach Strom aus/an nötig."
        elif act == "reboot":
            q = f"🔄 {ICON[host]} {host} neu starten?\nDauert ~1–2 Min, Bots sind solange weg."
        else:
            return "Aktion unbekannt", MAIN
        return q, kb([[("✅ Ja", f"c|{act}|{host}|{arg}"), BACK]])
    if kind == "c":
        args = (act, arg) if arg else (act,)
        rc, out = run(host, *args)
        icon = "✅" if rc == 0 else "❌"
        return f"{icon} {host}: {LABEL[act]} {arg}\n{out[-3500:]}", MAIN
    return "?", MAIN


# ---------- /live ----------
FAST, SLOW, DURATION = 10, 60, 600
THROTTLE_BITS = {0x1: "Unterspannung", 0x2: "Takt gedrosselt", 0x4: "gedrosselt", 0x8: "Temperaturgrenze"}


def throttled_text(th):
    if th is None:
        return "throttled ?"
    try:
        v = int(th, 16)
    except (TypeError, ValueError):
        return "throttled ?"
    if v == 0:
        return "✅ nicht gedrosselt"
    now = [n for b, n in THROTTLE_BITS.items() if v & b]
    boot = [n for b, n in THROTTLE_BITS.items() if v & (b << 16)]
    parts = ([", ".join(now) + " jetzt"] if now else []) + ([", ".join(boot) + " seit Boot"] if boot else [])
    return f"⚠️ {th}: " + "; ".join(parts)


def fmt_up(s):
    s = int(s or 0)
    d, h, m = s // 86400, s % 86400 // 3600, s % 3600 // 60
    return f"{d} d {h} h" if d else (f"{h} h {m} min" if h else f"{m} min")


def gb(b):
    return f"{(b or 0) / 1e9:.0f}" if (b or 0) >= 1e10 else f"{(b or 0) / 1e9:.1f}"


CSTATE = {"up": "", "healthy": "", "unhealthy": "⚠", "starting": "…", "restarting": "↻"}


def host_block(host, m, prev):
    """Werte eines Pis -> Textblock. prev: letzter Messwert dieses Hosts (für Trend und CPU-%)."""
    icon = ICON.get(host, "🖥")
    if not m or "error" in m:
        return f"{icon} {host} ⚠️ nicht erreichbar"
    t = m.get("temp")
    trend = ""
    if t is not None and prev and prev.get("temp") is not None:
        d = t - prev["temp"]
        trend = " ↑" if d >= 0.5 else (" ↓" if d <= -0.5 else " →")
    temp = f"{t:.1f} °C{trend}" if t is not None else "? °C"
    load = (m.get("load") or [None])[0]
    cpu = ""
    c, pc = m.get("cpu") or [], (prev or {}).get("cpu") or []
    if len(c) == 2 and len(pc) == 2 and None not in c + pc and c[1] > pc[1]:
        cpu = f"CPU {100 * (c[0] - pc[0]) / (c[1] - pc[1]):.0f} % · "
    cpu += f"Last {load:.2f}" if load is not None else "Last ?"
    ram = m.get("ram") or [None, None]
    ram_t = f"RAM {ram[0] / 1024:.1f}/{ram[1] / 1024:.1f} GB" if None not in ram else "RAM ?"
    dk = m.get("disk") or [None, None, None]
    disk_t = f"SSD {dk[2]} % ({gb(dk[0])}/{gb(dk[1])} GB)" if None not in dk else "SSD ?"
    lines = [f"{icon} {host} {temp} · {throttled_text(m.get('throttled'))}",
             f"{cpu} · {ram_t}", f"{disk_t} · up {fmt_up(m.get('uptime'))}"]
    cs = [c for c in (m.get("containers") or []) if c.get("s") not in ("exited", "created", "dead")]
    down = [c["n"] for c in (m.get("containers") or []) if c.get("s") in ("exited", "dead")]
    if cs or down:
        lines.append("🐳 " + ", ".join(c["n"] + CSTATE.get(c.get("s"), "?") for c in cs)
                     + (f" · ⛔ {', '.join(down)}" if down else ""))
    if m.get("bots"):
        lines.append("🤖 " + ", ".join(m["bots"]))
    return "\n".join(lines)


def render(data, prev, left, interval, stamp, final=""):
    head = (f"📈 Live · {stamp} · " + (final or f"noch {max(1, round(left / 60))} Min · alle {interval} s"))
    blocks = [host_block(h, data.get(h), prev.get(h)) for h in HOSTS]
    return "\n\n".join([head] + blocks)


def metrics(host):
    rc, out = run(host, "metrics")
    for line in reversed(out.splitlines()):
        if line.startswith("{"):
            try:
                return json.loads(line)
            except ValueError:
                break
    return {"error": out[-200:]}


def collect():
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(len(HOSTS)) as ex:
        fut = {h: ex.submit(metrics, h) for h in HOSTS}
        return {h: f.result() for h, f in fut.items()}


def tg_error(e):
    """Telegram-Fehler -> (code, beschreibung, retry_after)."""
    code, desc, retry = getattr(e, "code", None), str(e), 0
    try:
        body = json.loads(e.read().decode())
        code, desc = body.get("error_code", code), body.get("description", desc)
        retry = int((body.get("parameters") or {}).get("retry_after") or 0)
    except Exception:
        pass
    return code, desc, retry


def edit(call, chat, mid, text, markup=None, sleep=time.sleep):
    """editMessageText -> 'ok' | 'same' | 'gone' | 'retry' | 'error'. 429: wartet retry_after (max 60 s)."""
    kw = {"reply_markup": markup} if markup is not None else {}
    try:
        call("editMessageText", chat_id=chat, message_id=mid, text=text[:4000],
             disable_web_page_preview="true", **kw)
        return "ok"
    except Exception as e:
        code, desc, retry = tg_error(e)
        d = (desc or "").lower()
        if "not modified" in d:
            return "same"
        if code == 429:
            sleep(min(retry or 5, 60))
            return "retry"
        if "not found" in d or "can't be edited" in d:
            return "gone"
        print("edit", code, desc, flush=True)
        return "error"


def live_kb(run_id, interval):
    tog = ("🐢 60 s", f"l|slow|{run_id}") if interval == FAST else ("⚡ 10 s", f"l|fast|{run_id}")
    return kb([[("⏹ Stopp", f"l|stop|{run_id}"), tog]])


class LiveRun:
    """Eine Live-Nachricht: alle FAST (bzw. SLOW) s neu, endet nach DURATION s oder per stop()."""

    def __init__(self, call, chat, mid, run_id, collect=collect, now=time.monotonic, wait=None,
                 sleep=time.sleep, stamp=lambda: time.strftime("%H:%M:%S"), duration=DURATION):
        self.call, self.chat, self.mid, self.id = call, chat, mid, run_id
        self.collect, self.now, self.sleep, self.stamp, self.duration = collect, now, sleep, stamp, duration
        self.interval, self.reason, self.edits = FAST, "", 0
        self._wake = threading.Event()
        self._wait = wait or (lambda t: self._wake.wait(t))
        self.thread = None

    def stop(self, reason="⏹ gestoppt"):
        self.reason = self.reason or reason
        self._wake.set()

    def set_interval(self, sec):
        self.interval = sec
        self._wake.set()

    def start(self):
        self.thread = threading.Thread(target=self.loop, daemon=True)
        self.thread.start()

    def loop(self):
        end, prev, data, fails = self.now() + self.duration, {}, {}, 0
        while not self.reason:
            left = end - self.now()
            if left <= 0:
                self.reason = "⏹ beendet (10 Min)"
                break
            self._wake.clear()   # Stopp/Takt-Wechsel ab jetzt weckt das Warten sofort
            data = self.collect()
            text = render(data, prev, left, self.interval, self.stamp())
            prev = {h: data.get(h) for h in HOSTS if data.get(h) and "error" not in data[h]} or prev
            r = edit(self.call, self.chat, self.mid, text, live_kb(self.id, self.interval), self.sleep)
            self.edits += r in ("ok", "same")
            if r == "gone":
                self.reason = "gone"
                break
            fails = fails + 1 if r == "error" else 0
            if fails >= 3:
                self.reason = "⚠️ abgebrochen (Telegram-Fehler)"
                break
            self._wait(min(self.interval, max(left, 0.1)))
        if self.reason != "gone":
            final = f"{self.reason} · /live startet neu"
            text = render(data, prev, 0, self.interval, self.stamp(), final=final) if data else f"📈 Live {final}"
            for _ in range(2):   # bei 429 einmal nachfassen
                if edit(self.call, self.chat, self.mid, text, {"inline_keyboard": []}, self.sleep) != "retry":
                    break
        with _LIVE_LOCK:
            if LIVE.get("run") is self:
                LIVE["run"] = None


_LIVE_LOCK = threading.Lock()
LIVE = {"run": None, "n": 0}


def start_live(to, sender=None, factory=LiveRun):
    """/live: höchstens ein Lauf. Ein laufender wird beendet, der neue startet in einer neuen Nachricht."""
    sender = sender or send
    with _LIVE_LOCK:
        old = LIVE.get("run")
        if old:
            old.stop("⏹ beendet (neuer Lauf)")
        LIVE["n"] += 1
        run_id = f"{int(time.time()) % 100000}{LIVE['n']}"
    mid = sender("📈 Live startet …", live_kb(run_id, FAST), to)
    if not mid:
        return None
    r = factory(call, to["chat_id"], mid, run_id)
    with _LIVE_LOCK:
        LIVE["run"] = r
    r.start()
    return r


def live_callback(data):
    """l|stop|id, l|slow|id, l|fast|id -> Antworttext (answerCallbackQuery)."""
    p = data.split("|")
    r = LIVE.get("run")
    if len(p) < 3 or not r or r.id != p[2]:
        return "abgelaufen", True
    if p[1] == "stop":
        r.stop("⏹ gestoppt")
        return "⏹", False
    if p[1] == "slow":
        r.set_interval(SLOW)
        return "🐢 60 s", False
    if p[1] == "fast":
        r.set_interval(FAST)
        return "⚡ 10 s", False
    return "?", False


# ---------- Themen (/hier, /themen) ----------
TOPIC_LABEL = {"system": "System", "security": "Security"}
TOPIC_BOTS = {"system": "Admin-Bot, Uptime Kuma, Watchdog, Backup",
              "security": "Security-Bot: /lab, /sicherheit, /radar, /alarme; Sicherheitsbericht So 18:00"}


def topic_title(msg):
    """Thementitel aus der Nachricht: in Forum-Themen zeigt reply_to_message auf die Service-Nachricht
    forum_topic_created (außer der Besitzer antwortet gerade auf eine andere Nachricht)."""
    r = msg.get("reply_to_message") or {}
    return (r.get("forum_topic_created") or {}).get("name")


def hier(msg):
    """/hier [name] in einem Gruppen-Thema -> Zuordnung speichern. -> Antworttext."""
    chat = msg.get("chat") or {}
    if str(chat.get("id")) == hl.owner_id() or chat.get("type") not in ("supergroup", "group"):
        return "/hier funktioniert nur in einem Thema der Homelab-Gruppe."
    tid = msg.get("message_thread_id") if msg.get("is_topic_message") else None
    if not tid:
        return "Das ist das Thema „Allgemein“ (ohne Themen-ID). Bitte /hier im jeweiligen Thema schreiben."
    arg = " ".join((msg.get("text") or "").split()[1:])
    title = topic_title(msg)
    name = hl.topic_from_title(arg) if arg else hl.topic_from_title(title)
    if not name:
        return (f"Thema „{arg or title or '?'}“ kenne ich nicht. Mit Namen: /hier " + "|".join(hl.TOPICS))
    hl.save_topic(name, chat["id"], tid)
    return f"✅ Thema {TOPIC_LABEL.get(name, name)} gespeichert (ID {tid}). Hierher kommt: {TOPIC_BOTS.get(name, '')}."


def themen_text():
    gid = hl.group_id()
    lines = [f"Gruppe: {gid or 'noch nicht gesetzt'}"]
    for n in hl.TOPICS:
        _, tid = hl.topic(n)
        if n in hl.TOPIC_FALLBACK and not hl._group_conf().get(f"TOPIC_{n.upper()}"):
            tid = None   # Fallback-Thema nicht als eigene Zuordnung zeigen
        lines.append(f"{'✅' if tid else '❌'} {TOPIC_LABEL.get(n, n)}: {f'Thread-ID {tid}' if tid else 'fehlt (/hier im Thema)'}"
                     f" – {TOPIC_BOTS.get(n, '')}")
    if not all(hl.topic(n)[1] for n in hl.TOPICS if n not in hl.TOPIC_FALLBACK):
        lines.append("Ohne Zuordnung landet die Meldung in deinem Privatchat.")
    _, sys_tid = hl.topic("system")
    if sys_tid:
        lines.append(f"Uptime Kuma → Telegram → „Message Thread ID“: {sys_tid}")
    return "\n".join(lines)


def sec_bot():
    """Gibt es den Security-Bot (bot-security.env)? Dann gehören /lab und /sicherheit dorthin."""
    return bool(bot_token("security"))


SEC_AT_START = sec_bot()   # Menü wird beim Start gesetzt; kommt der Token später, startet der Bot neu (main)
SEC_ITEMS = [] if SEC_AT_START else [labmod.COMMAND, ("sicherheit", "si", "Sicherheitsbericht jetzt")]
CMDS = tgcmd.Cmds([("status", "s", "Beide Pis"), ("actions", "a", "Neustart / Aus / Dienst neu starten"),
                   ("live", "l", "Live-Werte (alle 10 s, 10 Min)"), ("hier", "hi", "Dieses Thema zuordnen"),
                   ("themen", "t", "Themen-Zuordnung"), *SEC_ITEMS,
                   ("delete", "d", "Chat aufräumen"),
                   ("hilfe", "h", "Alle Befehle")],
                  {"/pis": "/actions", "/pi": "/actions", "/p": "/actions", "/dienste": "/actions", "/di": "/actions",
                   "/lb": "/lab", "/si": "/sicherheit"})
COMMANDS = CMDS.tuples()
HELP = CMDS.help("🖥 Homelab-Steuerung")
SECURITY_CMDS = {"/lab", "/sicherheit"}   # ohne Security-Bot: gelten auch ohne @bot im Thema Security
_SEC_USER = {}


def sec_pointer(cmd):
    """Alias: /lab bzw. /sicherheit gibt es jetzt beim Security-Bot."""
    if "u" not in _SEC_USER:
        _SEC_USER["u"] = hl.username(bot_token("security"), tries=1) or ""
    who = f"@{_SEC_USER['u']}" if _SEC_USER["u"] else "dem Security-Bot"
    return f"🛡 {cmd} gibt es jetzt bei {who} im Thema Security."
_LOG = None


def msglog():
    global _LOG
    _LOG = _LOG or tgcmd.MsgLog("admin")
    return _LOG


def on_message(msg, me):
    """Eingehende Nachricht -> (text, keyboard|None), "live" (Live-Lauf starten) oder None (nicht für diesen Bot)."""
    text = (msg.get("text") or "").strip()
    head = text.split()[0] if text else ""
    cmd, _, at = head.partition("@")
    frm = str((msg.get("from") or {}).get("id", ""))
    # /hier muss auch in einer noch unbekannten Gruppe gehen (GROUP_ID wird erst damit gesetzt)
    if CMDS.resolve(cmd) == "/hier" and (not at or at.lower() == (me or "").lower()) and frm == hl.owner_id():
        return hier(msg), None
    if not hl.allowed(msg):
        return None
    c = hl.command(msg, me, "system")
    if c is None:
        if sec_bot():   # das Thema Security bedient dann der Security-Bot
            return None
        c = hl.command(msg, me, "security")
        if c is None or CMDS.resolve(c) not in SECURITY_CMDS:
            return None
    msglog().remember(msg.get("message_id"), (msg.get("chat") or {}).get("id"), "me")
    c = CMDS.resolve(c)
    if c == "/delete":
        return tgcmd.delete_panel()
    if c == "/status":
        return status_text(), MAIN
    if c == "/actions":
        return actions_menu()
    if c == "/live":
        return "live"
    if c == "/themen":
        return themen_text(), None
    if c in SECURITY_CMDS and sec_bot():
        return sec_pointer(c), None
    if c == "/lab":
        return labmod.menu()
    if c == "/sicherheit":
        return "sec"
    return HELP, MAIN


# ---------- /sicherheit (dünne Anbindung; Logik + Senden in security/report/report.py) ----------
REPORT = str(ROOT / "security" / "report" / "report.py")


def start_security(to, popen=subprocess.Popen):
    """Bericht als eigener Prozess (~1 Min: SSH zu pi-services, ggf. KI-Text); antwortet selbst in denselben Chat."""
    log = Path.home() / "secreport-data" / "report.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    args = ["python3", REPORT, "send", str(to.get("chat_id")), str(to.get("message_thread_id") or "")]
    with open(log, "a") as f:
        popen(args, stdout=f, stderr=subprocess.STDOUT, start_new_session=True)
    return "🛡 Bericht wird erstellt …"


# ---------- Telegram ----------
TOKEN = bot_token("admin")


def call(method, **p):
    return hl.api(TOKEN, method, **p)


def send(text, markup=None, to=None):
    """-> message_id (oder None)."""
    kw = {"reply_markup": markup} if markup else {}
    to = to or hl.target_kw("system")
    try:
        r = call("sendMessage", **to, text=text[:4000], disable_web_page_preview="true", **kw)
    except Exception as e:
        print("send", tg_error(e)[:2], flush=True)
        return None
    mid = ((r or {}).get("result") or {}).get("message_id")
    msglog().remember(mid, to.get("chat_id"))
    return mid


DEFERRED = {}   # (chat, mid) -> [text, markup, fällig] – von Telegram gedrosselte Bearbeitungen (429)


def show(m, text, markup):
    """Knopf-Antwort: dieselbe Nachricht bearbeiten (kein Verlauf voller Menüs), sonst neu senden.
    Bei 429 (Gruppen: ~20 Bearbeitungen/Min) NICHT warten – sonst hängt der ganze Bot und Knöpfe laufen
    in „query is too old“ –, sondern den neuesten Stand vormerken und später nachziehen."""
    key, markup = (m["chat"]["id"], m["message_id"]), markup or {"inline_keyboard": []}
    if key in DEFERRED:   # schon gedrosselt: nur neuesten Stand merken
        DEFERRED[key][:2] = [text, markup]
        return
    r = edit(call, key[0], key[1], text, markup, sleep=lambda s: DEFERRED.__setitem__(key, [text, markup, time.time() + s]))
    if r in ("gone", "error"):
        send(text, markup, to=hl.reply_kw(m))


def flush_deferred(now=None):
    """Fällige gedrosselte Bearbeitungen nachholen. -> Sekunden bis zur nächsten fälligen (oder None)."""
    now = time.time() if now is None else now
    for key, (text, markup, due) in list(DEFERRED.items()):
        if due <= now:
            DEFERRED.pop(key)
            edit(call, key[0], key[1], text, markup, sleep=lambda s, k=key, t=text, mk=markup: DEFERRED.__setitem__(k, [t, mk, time.time() + s]))
    return min((d for _, _, d in DEFERRED.values()), default=None)


def answer(q, text=""):
    """answerCallbackQuery darf nie die eigentliche Aktion verhindern (z. B. „query is too old“)."""
    try:
        call("answerCallbackQuery", callback_query_id=q["id"], text=text)
    except Exception as e:
        print(time.strftime("%H:%M:%S"), "answer:", tg_error(e)[:2], flush=True)


def on_callback(q):
    m = q.get("message") or {}
    d = q.get("data") or ""
    if d.startswith("del|"):
        txt = tgcmd.handle_delete(call, m["chat"]["id"], d.split("|")[1], m["message_id"],
                                  msglog(), owner_chat=hl.owner_id())
        answer(q, txt)
        return
    if d.startswith("l|"):
        txt, stale = live_callback(d)
        answer(q, txt)
        if stale:
            try:
                call("editMessageReplyMarkup", chat_id=m["chat"]["id"], message_id=m["message_id"],
                     reply_markup={"inline_keyboard": []})
            except Exception:
                pass
        return
    answer(q, "…")
    if labmod.is_callback(d):
        show(m, *labmod.callback(d, lambda text, markup: show(m, text, markup)))
        return
    if d == "m|live":
        start_live(hl.reply_kw(m))
        return
    show(m, *handle_callback(d))


def main():
    if not TOKEN or not hl.owner_id():
        sys.exit("Token Admin-Bot (bot-admin.env) oder Chat-ID fehlt")
    me = hl.username(TOKEN)
    print("Admin-Bot @", me, "Befehle:", hl.set_commands(TOKEN, COMMANDS), flush=True)
    off = 0
    while True:
        try:
            nxt = flush_deferred()
            t0 = time.time()
            wait = 50 if nxt is None else max(1, min(50, int(nxt - t0) + 1))
            ups = call("getUpdates", offset=off, timeout=wait).get("result", [])
        except Exception as e:
            print(time.strftime("%H:%M:%S"), "getUpdates:", tg_error(e)[:2], flush=True)
            time.sleep(10); continue
        if ups:
            kinds = ",".join((list(u)[1:] or ["?"])[0] for u in ups)
            lag = [int(time.time() - (u.get("message") or (u.get("callback_query") or {}).get("message") or {}).get("date", time.time()))
                   for u in ups if "message" in u]
            print(time.strftime("%H:%M:%S"), f"poll {time.time()-t0:.1f}s", len(ups), kinds, "lag", lag, flush=True)
        if not SEC_AT_START and sec_bot():
            print("Security-Bot eingetragen – Neustart ohne /lab, /sicherheit im Menü", flush=True)
            sys.exit(0)   # cron startet binnen 1 Min neu
        for u in ups:
            off = u["update_id"] + 1
            try:
                if "callback_query" in u:
                    if hl.allowed_cb(u["callback_query"]):
                        on_callback(u["callback_query"])
                elif "message" in u:
                    r = on_message(u["message"], me)
                    if r == "live":
                        start_live(hl.reply_kw(u["message"]))
                    elif r == "sec":
                        to = hl.reply_kw(u["message"])
                        send(start_security(to), to=to)
                    elif r:
                        send(*r, to=hl.reply_kw(u["message"]))
            except Exception as e:
                print(time.strftime("%H:%M:%S"), "Fehler:", tg_error(e)[:2], (list(u)[1:] or ["?"])[0], flush=True)


if __name__ == "__main__":
    main()
