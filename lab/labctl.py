#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Übungs-Lab auf pi-base (Juice Shop, DVWA, Zugangsbox) – gesamte Logik für Telegram und cron.

Bots binden nur an (Security-Bot; Admin-Bot nur ohne Security-Bot-Token):
  COMMAND                     (name, kurz, beschreibung) für tgcmd.Cmds
  menu()                      -> (text, keyboard)            für /lab
  is_callback(data)           True für Knöpfe dieses Moduls ("lab|…")
  callback(data, show)        -> (text, keyboard) sofort; Start/Stopp laufen im Hintergrund und
                                 rufen danach show(text, keyboard) mit dem Ergebnis auf
CLI (cron/Jobs):  python3 labctl.py start | stop | stand | zugang | autostop
Auto-Stopp: cron alle 5 Min (autostop) stoppt das Lab 3 h nach dem Start, Meldung ins Thema security.
Fortschritt = Juice-Shop-eigene API /api/Challenges (gelöst ja/nein je Challenge), kein KI-Urteil.
Der Juice Shop setzt seine Daten bei jedem Neustart zurück; der Fortschritt wird deshalb über seinen
eingebauten Continue-Code gesichert (vor dem Stopp, alle 5 Min) und nach dem Start wieder eingespielt.
"""
import json, re, subprocess, sys, threading, time
from pathlib import Path

H = Path(__file__).resolve().parent
ROOT = H.parent
DATA = Path.home() / "lab-data"
STAMP = DATA / "started"
CODE_FILE = DATA / "juice-continue-code"
LIMIT = 3 * 3600
sys.path.insert(0, str(ROOT / "lib"))
import hl  # noqa: E402
BIND, PORT = hl.setting("PI_BASE_TS_IP"), 2222   # Tailscale-IPv4 von pi-base (homelab.env), nur dort lauscht die Box
TOPIC = "security"
JUICE = "http://juice-shop:3000"
BOX = "lab-box"
CONTAINERS = ("lab-juice-shop", "lab-dvwa", "lab-dvwa-db", "lab-box")
COMMAND = ("lab", "lb", "Übungs-Lab: Start / Stopp / Stand / Zugang")


# ---------- Shell ----------
def sh(cmd, timeout=60):
    """-> (rc, ausgabe). Einzige Stelle mit subprocess (Tests ersetzen sie)."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except subprocess.TimeoutExpired:
        return 124, "Zeitüberschreitung"
    except OSError as e:
        return 127, str(e)


def dc(*args, timeout=600):
    return sh(["bash", str(H / "dc.sh"), *args], timeout=timeout)


def running():
    """Namen der laufenden Lab-Container."""
    rc, out = sh(["docker", "ps", "--filter", "label=com.docker.compose.project=lab", "--format", "{{.Names}}"], 20)
    return sorted(n for n in out.split() if n in CONTAINERS) if rc == 0 else []


def juice(path, method="GET", timeout=15):
    """HTTP an den Juice Shop über die Box (einziger Weg ins interne Lab-Netz). -> (rc, body)"""
    return sh(["docker", "exec", BOX, "curl", "-s", "-f", "-m", str(timeout - 3), "-X", method, JUICE + path], timeout)


def tailscale_up():
    rc, out = sh(["ip", "-4", "addr", "show"], 10)
    return bool(BIND) and f"inet {BIND}/" in out


def notify(text):
    try:
        sys.path.insert(0, str(ROOT / "lib"))
        import hl
        hl.telegram(text, "security" if hl.bot_token("security") else "admin", TOPIC)
    except Exception as e:
        print("notify", type(e).__name__, flush=True)


# ---------- Zeit / Auto-Stopp ----------
def started_at():
    try:
        return float(STAMP.read_text().strip())
    except (OSError, ValueError):
        return None


def set_started(t):
    DATA.mkdir(parents=True, exist_ok=True)
    STAMP.write_text(f"{int(t)}\n")


def due(started, now, limit=LIMIT):
    """True, wenn das Lab gestoppt werden muss."""
    return started is not None and now - started >= limit


def left_text(started, now, limit=LIMIT):
    if started is None:
        return "Auto-Stopp ?"
    m = max(0, int((started + limit - now) // 60))
    return f"Auto-Stopp in {m // 60} h {m % 60:02d} min"


# ---------- Juice-Shop-Fortschritt ----------
def parse_progress(raw):
    """/api/Challenges (JSON-Text oder dict) -> {"solved", "total", "by": {stufe: [gelöst, gesamt]}} oder None.
    Im Docker-Betrieb deaktivierte Challenges (disabledEnv „Docker“) zählen nicht mit."""
    try:
        d = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
        items = d["data"] if isinstance(d, dict) else d
    except (ValueError, KeyError, TypeError):
        return None
    if not isinstance(items, list):
        return None
    by, solved, total = {}, 0, 0
    for c in items:
        if not isinstance(c, dict) or "solved" not in c:
            continue
        env = c.get("disabledEnv")
        envs = env if isinstance(env, list) else [env]
        if any(str(e).lower() == "docker" for e in envs if e):
            continue
        try:
            lvl = int(c.get("difficulty") or 0)
        except (TypeError, ValueError):
            lvl = 0
        s = bool(c.get("solved"))
        b = by.setdefault(lvl, [0, 0])
        b[0] += s; b[1] += 1
        solved += s; total += 1
    return {"solved": solved, "total": total, "by": dict(sorted(by.items()))} if total else None


def fmt_progress(p):
    if not p:
        return "🧃 Juice Shop: Fortschritt nicht lesbar"
    pct = round(100 * p["solved"] / p["total"])
    lv = " · ".join(f"{k}★ {s}/{t}" for k, (s, t) in p["by"].items())
    return f"🧃 Juice Shop: {p['solved']}/{p['total']} gelöst ({pct} %)\n{lv}"


def progress():
    rc, out = juice("/api/Challenges")
    return parse_progress(out) if rc == 0 else None


CODE_RE = re.compile(r"^[A-Za-z0-9]{1,500}$")


def save_code():
    """Continue-Code des Juice Shop sichern (nur wenn etwas gelöst ist). -> True/False"""
    rc, out = juice("/rest/continue-code")
    try:
        code = json.loads(out).get("continueCode") if rc == 0 else None
    except ValueError:
        code = None
    if not code or not CODE_RE.match(code):
        return False
    p = progress()
    if not p or not p["solved"]:
        return False   # frisch gestarteter Shop: alten Code nicht mit „nichts gelöst“ überschreiben
    DATA.mkdir(parents=True, exist_ok=True)
    CODE_FILE.write_text(code + "\n")
    return True


def restore_code():
    try:
        code = CODE_FILE.read_text().strip()
    except OSError:
        return False
    if not CODE_RE.match(code):
        return False
    return juice(f"/rest/continue-code/apply/{code}", method="PUT")[0] == 0


def wait_juice(timeout=240, sleep=time.sleep):
    for _ in range(max(1, timeout // 5)):
        if juice("/rest/admin/application-version", timeout=8)[0] == 0:
            return True
        sleep(5)
    return False


# ---------- Aktionen ----------
def start(now=None):
    """Lab starten (oder Timer neu setzen, wenn es schon läuft). -> Text"""
    now = now or time.time
    if set(CONTAINERS) <= set(running()):
        set_started(now())
        return "▶️ Lab läuft bereits – Auto-Stopp wieder in 3 h"
    if not tailscale_up():
        return f"❌ Tailscale-IP {BIND} fehlt – Port 2222 kann nicht gebunden werden"
    if sh(["docker", "image", "inspect", "lab-box:local"], 20)[0] != 0:
        return "❌ Box-Image fehlt (bash ~/homelab/lab/install.sh)"
    rc, out = dc("up", "-d", "--no-build", timeout=900)
    if rc != 0:
        return "❌ Start fehlgeschlagen\n" + out[-800:]
    set_started(now())
    ok = wait_juice()
    restored = ok and restore_code()
    return ("✅ Lab läuft – Auto-Stopp in 3 h\n" + ("" if ok else "⚠️ Juice Shop antwortet noch nicht\n")
            + ("Fortschritt wiederhergestellt\n" if restored else "") + ssh_line())


def stop(reason="⏹ Lab gestoppt"):
    if not running():
        STAMP.unlink(missing_ok=True)
        return "⏹ Lab ist aus"
    if "lab-juice-shop" in running():
        save_code()
    rc, out = dc("stop", timeout=180)
    if rc != 0:
        return "❌ Stopp fehlgeschlagen\n" + out[-800:]
    STAMP.unlink(missing_ok=True)
    return reason


def mem_text():
    rc, out = sh(["docker", "stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}}", *running()], 30)
    if rc != 0 or not out:
        return ""
    return "RAM: " + " · ".join(f"{n.replace('lab-', '')} {u.split('/')[0].strip()}"
                                for n, u in (l.split(" ", 1) for l in out.splitlines() if " " in l))


def stand_text(now=None):
    now = now or time.time
    r = running()
    if not r:
        return "📊 Lab ist aus"
    missing = [c.replace("lab-", "") for c in CONTAINERS if c not in r]
    lines = [f"📊 Lab läuft · {left_text(started_at(), now())}"]
    if missing:
        lines.append("⚠️ fehlt: " + ", ".join(missing))
    m = mem_text()
    if m:
        lines.append(m)
    lines.append(fmt_progress(progress()) if "lab-juice-shop" in r else "🧃 Juice Shop läuft nicht")
    return "\n".join(lines)


def ssh_line():
    return f"ssh -p {PORT} root@{BIND}"


def access_text():
    return ("🔑 Zugang (nur Tailscale, nur Schlüssel)\n"
            f"{ssh_line()}\n"
            f"Juice Shop: ssh -p {PORT} -L 3000:juice-shop:3000 root@{BIND} → http://localhost:3000\n"
            f"DVWA: ssh -p {PORT} -L 4280:dvwa:80 root@{BIND} → http://localhost:4280\n"
            "Neuer Schlüssel (auf pi-base): bash ~/homelab/ops/tools/lab-addkey.sh")


def autostop(now=None):
    """cron alle 5 Min: Continue-Code sichern, nach 3 h stoppen. -> Text (fürs Log) oder ''."""
    now = now or time.time
    r = running()
    if not r:
        STAMP.unlink(missing_ok=True)
        return ""
    st = started_at()
    if st is None:   # von Hand gestartet -> ab jetzt 3 h
        set_started(now())
        return "Startzeit gesetzt"
    if not due(st, now()):
        if "lab-juice-shop" in r:
            save_code()
        return ""
    msg = stop("⏹ Lab nach 3 h automatisch gestoppt")
    notify(msg)
    return msg


# ---------- Telegram ----------
def kb(rows):
    return {"inline_keyboard": [[{"text": t, "callback_data": d} for t, d in row] for row in rows]}


MENU_KB = kb([[("▶️ Start", "lab|start"), ("⏹ Stopp", "lab|stop")],
              [("📊 Stand", "lab|stand"), ("🔑 Zugang", "lab|zugang")]])


def menu():
    state = "läuft" if running() else "aus"
    return f"🧪 Übungs-Lab ({state}) · Juice Shop, DVWA, Box\nAuto-Stopp 3 h nach Start", MENU_KB


def is_callback(data):
    return (data or "").startswith("lab|")


def _bg(fn, show, runner):
    def work():
        try:
            text = fn()
        except Exception as e:
            text = f"❌ Fehler: {type(e).__name__}"
        show(text, MENU_KB)
    runner(work)


def _thread(fn):
    threading.Thread(target=fn, daemon=True).start()


_BUSY = threading.Lock()


def callback(data, show, runner=_thread):
    """Knopf 'lab|start|stop|stand|zugang|menu' -> (text, keyboard) sofort.
    Start/Stopp dauern (Docker): Antwort „läuft …“, Ergebnis später über show(text, keyboard)."""
    act = (data or "").split("|")[1] if "|" in (data or "") else ""
    if act in ("start", "stop"):
        if not _BUSY.acquire(blocking=False):
            return "⏳ Lab: Start/Stopp läuft schon", MENU_KB

        def job():
            try:
                return start() if act == "start" else stop()
            finally:
                _BUSY.release()
        _bg(job, show, runner)
        return ("▶️ Lab startet …" if act == "start" else "⏹ Lab stoppt …"), None
    if act == "stand":
        return stand_text(), MENU_KB
    if act == "zugang":
        return access_text(), MENU_KB
    return menu()


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd == "start":
        print(start())
    elif cmd == "stop":
        print(stop())
    elif cmd == "stand":
        print(stand_text())
    elif cmd == "zugang":
        print(access_text())
    elif cmd == "autostop":
        out = autostop()
        if out:
            print(time.strftime("%F %T"), out, flush=True)
    else:
        print("Nutzung: labctl.py start | stop | stand | zugang | autostop")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
