# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Sentinel-Kern: SQLite, Konfig, Alarm mit Entprellung/Allowlist, Telegram, Knopf-Handling (nur Standardbibliothek).

Datenbank: ~/sentinel-data/sentinel.db, Tabelle alerts(ts = Unix-Zeit, host, kind, sev, text, repeats …) –
gelesen von security/report (Wochenbericht) und security/radar/bot.py (/alarme). Spaltennamen nicht ändern.
Konfig (optional, lokal): ~/.config/homelab/sentinel.json überschreibt DEFAULTS.
Absender: Security-Bot (bot-security.env) ins Thema security; Knopf „✅ war ich“ (callback „sn:ok:<host>:<id>“)
verarbeitet security/radar/bot.py über seinen Dispatcher und ruft hier on_callback(q).
DNS-Treffer (allow_key „domain:<eTLD+1>“) tragen stattdessen „✅ kenne ich“: setzt die Domain dauerhaft auf
~/sentinel-data/dns-allow.txt (nicht ~/.config/homelab – Änderungen dort meldet Sentinel selbst).
"""
import ipaddress
import json
import os
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "lib"))
import hl  # noqa: E402

DATA = Path(os.environ.get("SENTINEL_DATA", str(Path.home() / "sentinel-data")))
CONF_FILE = hl.CONF / "sentinel.json"
HONEYPOT_IP = hl.setting("PI_BASE_TS_IP")   # Tailscale-IPv4 von pi-base (homelab.env); leer = Köder aus
DNS_ALLOW = DATA / "dns-allow.txt"    # eine Domain je Zeile (eTLD+1), # = Kommentar; Knopf „✅ kenne ich“ schreibt hier

DEFAULTS = {
    "dedupe_s": 1800,                 # gleicher Alarm max. 1× je 30 Min
    "allow_hours": 24,                # „✅ war ich“ merkt die Quelle so lange
    "fail_threshold": 5,              # SSH-Fehlversuche je Quelle ...
    "fail_window_s": 600,             # ... in 10 Min
    "ssh_allow_sources": [],          # IPs/Netze, deren SSH-Logins nie alarmieren (z. B. eine Tailscale-IP)
    "ssh_allow_fingerprints": [],     # Schlüssel (SHA256:…), deren Logins nie alarmieren
    "sudo_allow_noninteractive": [r"^list\b", r"^/usr/sbin/(reboot|poweroff)$"],  # nur TTY=unknown (Bots/cron)
    "known_ports": [f"{HONEYPOT_IP}:2222"] if HONEYPOT_IP else [],   # Lab-Box (lab/docker-compose.yml)
    "audit_ignore": ["KEY_EXPIRY_TIME"],    # Tailscale-Audit: Routine (Key-Erneuerung)
    "buttons": True,                  # „✅ war ich“-Knopf (security/radar/bot.py verarbeitet „sn:“ über den Dispatcher)
    "honeypot_ip": HONEYPOT_IP,
    "honeypot_ports": {"2223": "ssh", "8081": "http", "3389": "rdp", "5900": "vnc"},
}

# Andere Pis: pi-base holt deren Alarme (agent.sh sentinel) und gibt „war ich“-Klicks weiter (agent.sh sentinel ok <id>)
REMOTES = {"pi-services": hl.setting("PI_SERVICES_SSH", "pi@pi-services")}
REMOTE_KEY = Path.home() / ".ssh/admin_pi_services"
# Stumm-Schalter des Security-Bots (/mode): gilt nur für ⚠️ (kommt dann ohne Ton), 🚨 Einbruchsalarme nie stumm
MODE_FILE = Path(os.environ.get("SECURITY_DATA", str(Path.home() / "security-data"))) / "mode.json"

SCHEMA = """
create table if not exists alerts(id integer primary key, ts integer not null, host text, kind text, key text,
    sev text, text text, allow_key text, sent integer default 0, repeats integer default 0, origin text default 'local',
    remote_id integer);
create unique index if not exists alerts_remote on alerts(host, remote_id) where remote_id is not null;
create index if not exists alerts_key on alerts(key, ts);
create table if not exists kv(k text primary key, v text);
create table if not exists known(kind text, key text, val text, first_seen integer, last_seen integer,
    primary key(kind, key));
create table if not exists allow(key text primary key, until integer, note text);
"""


def host():
    return socket.gethostname().split(".")[0]


def config():
    c = json.loads(json.dumps(DEFAULTS))
    try:
        c.update(json.loads(CONF_FILE.read_text()))
    except (OSError, ValueError):
        pass
    return c


def db(path=None):
    p = Path(path) if path else DATA / "sentinel.db"
    if str(p) != ":memory:":
        p.parent.mkdir(parents=True, exist_ok=True)
        try:
            p.parent.chmod(0o700)
        except OSError:
            pass
    c = sqlite3.connect(str(p), timeout=30)
    c.executescript(SCHEMA)
    return c


# ---------- Key/Value + Basis ----------
def kv_get(c, k, default=None):
    r = c.execute("select v from kv where k=?", (k,)).fetchone()
    if not r:
        return default
    try:
        return json.loads(r[0])
    except ValueError:
        return default


def kv_set(c, k, v):
    c.execute("insert or replace into kv values(?,?)", (k, json.dumps(v)))
    c.commit()


class Run:
    """Ein Lauf. dry=True: nichts senden, Zustand nur schreiben, wo noch keine Basis existiert
    (erste Runde = Basis), damit ein Trockenlauf keine echten Ereignisse „verbraucht“."""

    def __init__(self, c, dry=False, now=None, cfg=None, send=None):
        self.c, self.dry, self.now = c, dry, int(now or time.time())
        self.cfg = cfg or config()
        self.host = host()
        self.raised = []          # (sev, text) dieses Laufs
        self.notes = []           # Hinweise für Job/Status
        self._send = send

    def baseline(self, name):
        """True, wenn für <name> schon eine Basis existiert. Sonst False (= dieser Lauf legt sie an)."""
        return bool(kv_get(self.c, f"base:{name}"))

    def mark_base(self, name):
        if not self.baseline(name):
            kv_set(self.c, f"base:{name}", self.now)

    def may_write(self, name):
        return not self.dry or not self.baseline(name)

    def set(self, name, k, v):
        if self.may_write(name):
            kv_set(self.c, k, v)

    def alert(self, kind, key, text, sev="🚨", allow_key=None, dedupe_s=None):
        return alert(self.c, kind, key, text, sev, allow_key, dry=self.dry, now=self.now, cfg=self.cfg,
                     host_name=self.host, sink=self.raised, send=self._send, dedupe_s=dedupe_s)


def known(c, kind):
    return {k: json.loads(v) for k, v in c.execute("select key, val from known where kind=?", (kind,))}


def put_known(c, kind, key, val, now=None):
    now = int(now or time.time())
    c.execute("insert into known values(?,?,?,?,?) on conflict(kind, key) do update set val=excluded.val, "
              "last_seen=excluded.last_seen", (kind, key, json.dumps(val), now, now))


def drop_known(c, kind, key):
    c.execute("delete from known where kind=? and key=?", (kind, key))


# ---------- Domains: eTLD+1 und dauerhafte DNS-Allowlist („✅ kenne ich“) ----------
# Mehrteilige Endungen (Auszug der Public Suffix List, ohne Abhängigkeit): x.co.uk -> eigene Domain x.co.uk
MULTI_SUFFIX = {"co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "com.au", "net.au", "org.au", "co.nz",
                "co.jp", "ne.jp", "or.jp", "co.kr", "com.br", "com.cn", "com.tr", "com.mx", "co.in", "co.za", "com.sg",
                "com.hk", "com.tw", "co.at", "or.at", "gv.at", "com.ua", "com.pl", "com.es", "com.ar",
                "github.io", "gitlab.io", "pages.dev", "workers.dev", "vercel.app", "netlify.app", "web.app",
                "firebaseapp.com", "herokuapp.com", "azurewebsites.net", "cloudfront.net", "blogspot.com",
                "s3.amazonaws.com", "duckdns.org", "ngrok.io", "ngrok-free.app", "trycloudflare.com"}


def reg_domain(name):
    """'assets.cdn.contentsvc.com.' -> 'contentsvc.com' (eTLD+1, vereinfacht); IPs/Einzelnamen unverändert."""
    n = (name or "").strip().rstrip(".").lower()
    parts = n.split(".")
    if len(parts) <= 2 or all(p.isdigit() for p in parts) or ":" in n:
        return n
    for k in (3, 2):                     # längste bekannte Endung zuerst (s3.amazonaws.com vor amazonaws.com)
        if ".".join(parts[-k:]) in MULTI_SUFFIX:
            return ".".join(parts[-(k + 1):]) if len(parts) > k else n
    return ".".join(parts[-2:])


def dns_allowlist(path=None):
    try:
        lines = Path(path or DNS_ALLOW).read_text().splitlines()
    except OSError:
        return set()
    return {l.split("#", 1)[0].strip().lower().rstrip(".") for l in lines} - {""}


def dns_allowed(name, path=None):
    """Domain (oder ihre registrierbare Domain bzw. eine Oberdomain) steht auf der Allowlist?"""
    n = (name or "").strip().rstrip(".").lower()
    allow = dns_allowlist(path)
    parts = n.split(".")
    return any(".".join(parts[i:]) in allow for i in range(len(parts) - 1)) or reg_domain(n) in allow


def dns_allow_add(name, path=None, note="kenne ich"):
    p = Path(path or DNS_ALLOW)
    dom = reg_domain(name)
    if dom in dns_allowlist(p):
        return dom
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a") as f:
        f.write(f"{dom}  # {note} {time.strftime('%Y-%m-%d')}\n")
    return dom


# ---------- Allowlist („✅ war ich“) ----------
def allowed(c, key, now=None):
    if not key:
        return False
    r = c.execute("select until from allow where key=?", (key,)).fetchone()
    return bool(r) and r[0] > int(now or time.time())


def allow(c, key, hours=24, note="", now=None):
    c.execute("insert or replace into allow values(?,?,?)", (key, int(now or time.time()) + int(hours * 3600), note))
    c.commit()


def allow_alert(c, alert_id, now=None, note="war ich"):
    """Quelle eines Alarms (per ID) für allow_hours freigeben; DNS-Domains dauerhaft. -> Antworttext"""
    r = c.execute("select allow_key from alerts where id=? and origin='local'", (int(alert_id),)).fetchone()
    if not r or not r[0]:
        return "Alarm nicht gefunden"
    if r[0].startswith("domain:"):
        dom = dns_allow_add(r[0][7:])
        return f"✅ kenne ich: {dom} dauerhaft still (~/sentinel-data/dns-allow.txt)"
    h = config()["allow_hours"]
    allow(c, r[0], h, note, now)
    return f"✅ gemerkt: {r[0]} {h:g} h still"


# ---------- Alarm ----------
def button_cfg(cfg, allow_key):
    """DNS-Treffer bekommen „✅ kenne ich“ (dauerhaft), alles andere „✅ war ich“ (allow_hours)."""
    return dict(cfg or {}, button_text="✅ kenne ich") if (allow_key or "").startswith("domain:") else cfg


def alert(c, kind, key, text, sev="🚨", allow_key=None, dry=False, now=None, cfg=None, host_name=None,
          sink=None, send=None, dedupe_s=None):
    """Alarm melden. -> 'sent' | 'dry' | 'dup' | 'allowed' | 'unsent'
    Entprellung: gleicher key max. 1× je dedupe_s (Standard cfg, z. B. DNS 24 h); Wiederholungen zählen nur in repeats."""
    now = int(now or time.time())
    cfg = cfg or config()
    host_name = host_name or host()
    if allowed(c, allow_key, now) or ((allow_key or "").startswith("domain:") and dns_allowed(allow_key[7:])):
        return "allowed"
    r = c.execute("select id from alerts where key=? and ts>? and origin='local' order by ts desc limit 1",
                  (key, now - int(dedupe_s or cfg["dedupe_s"]))).fetchone()
    msg = f"{sev} {host_name}: {text}"
    if r:
        if not dry:
            c.execute("update alerts set repeats=repeats+1 where id=?", (r[0],))
            c.commit()
        return "dup"
    if sink is not None:
        sink.append((sev, msg))
    if dry:
        print("[trocken, nicht gesendet]", msg, flush=True)
        return "dry"
    cur = c.execute("insert into alerts(ts, host, kind, key, sev, text, allow_key) values(?,?,?,?,?,?,?)",
                    (now, host_name, kind, key, sev, text, allow_key))
    c.commit()
    ok = (send or deliver)(msg, cur.lastrowid if allow_key else None, button_cfg(cfg, allow_key))
    if ok:
        c.execute("update alerts set sent=1 where id=?", (cur.lastrowid,))
        c.commit()
    print(("gesendet: " if ok else "NICHT gesendet: ") + msg, flush=True)
    return "sent" if ok else "unsent"


def flush(c, cfg=None, now=None, send=None):
    """Nicht zugestellte Alarme (Telegram war weg) der letzten Stunde erneut senden."""
    now = int(now or time.time())
    cfg = cfg or config()
    for i, h, sev, text, ak in c.execute("select id, host, sev, text, allow_key from alerts where sent=0 and "
                                         "origin='local' and ts>?", (now - 3600,)).fetchall():
        if (send or deliver)(f"{sev} {h}: {text}", i if ak else None, button_cfg(cfg, ak)):
            c.execute("update alerts set sent=1 where id=?", (i,))
            c.commit()


# ---------- Telegram ----------
def sender():
    """Security-Bot, wenn eingerichtet, sonst Admin-Bot. -> (token, name)"""
    for b in ("security", "admin"):
        t = hl.bot_token(b)
        if t:
            return t, b
    return None, None


def target():
    """Thema security (Fallback System, dann Privatchat)."""
    return hl.target_kw("security")


def keyboard(alert_id, text="✅ war ich"):
    return {"inline_keyboard": [[{"text": text, "callback_data": f"sn:ok:{host()}:{alert_id}"}]]}


def muted(now=None):
    """Security-Bot /mode „🔕 1 h“ aktiv? (~/security-data/mode.json, mute_until)"""
    try:
        return float(json.loads(MODE_FILE.read_text()).get("mute_until") or 0) > (now or time.time())
    except (OSError, ValueError, AttributeError, TypeError):
        return False


def deliver(text, alert_id=None, cfg=None):
    tok, name = sender()
    kw = target()
    if not (tok and kw.get("chat_id")):
        return False
    extra = {}
    # Knopf nur über den Security-Bot: nur dessen getUpdates-Schleife (pi-base) verarbeitet „sn:“
    if alert_id and name == "security" and (cfg or {}).get("buttons"):
        extra["reply_markup"] = keyboard(alert_id, (cfg or {}).get("button_text") or "✅ war ich")
    if not text.startswith("🚨") and muted():
        extra["disable_notification"] = "true"     # ⚠️ während „stumm“: kommt, aber ohne Ton
    try:
        return bool(hl.api(tok, "sendMessage", text=text[:3900], disable_web_page_preview="true", **kw, **extra).get("ok"))
    except Exception as e:  # Netz weg -> flush() versucht es beim nächsten Lauf
        print("telegram", type(e).__name__, flush=True)
        return False


def remote_ok(name, alert_id, run=subprocess.run):
    """„war ich“ für einen Alarm eines anderen Pis: dort agent.sh sentinel ok <id> (Forced Command, nur Ziffern)."""
    try:
        p = run(["ssh", "-i", str(REMOTE_KEY), "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", REMOTES[name],
                 f"sentinel ok {int(alert_id)}"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"{name} nicht erreichbar ({type(e).__name__})"
    out = (p.stdout or "").strip().splitlines()
    return out[-1][:150] if out else f"{name}: keine Antwort"


def on_callback(q, c=None, now=None, run=subprocess.run):
    """Knopf „✅ war ich“ (callback_data 'sn:ok:<host>:<id>'), aufgerufen vom Dispatcher in security/radar/bot.py.
    Nur der Besitzer (hl.allowed_cb). -> Antworttext (answerCallbackQuery) oder None, wenn nicht von Sentinel."""
    p = ((q or {}).get("data") or "").split(":")
    if len(p) != 4 or p[:2] != ["sn", "ok"] or not p[3].isdigit():
        return None
    if not hl.allowed_cb(q):
        return "nicht erlaubt"
    if p[2] == host():
        return allow_alert(c or db(), p[3], now)
    if p[2] in REMOTES:
        return remote_ok(p[2], p[3], run)
    return f"unbekannter Host {p[2]}"


# ---------- IP -> Gerätename ----------
def ip_scope(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "?"
    if a in ipaddress.ip_network("100.64.0.0/10") or (a.version == 6 and a in ipaddress.ip_network("fd7a:115c:a1e0::/48")):
        return "tailnet"
    if a.is_loopback:
        return "lokal"
    if a.is_private or a.is_link_local:
        return "LAN"
    return "Internet"


def ip_name(c, ip):
    """Gerätename für Tailscale-IPs (aus der Geräteliste, z. B. 'phone'), sonst 'LAN'/'Internet'/'lokal'."""
    for k, v in c.execute("select key, val from known where kind='ts_device'"):
        d = json.loads(v)
        if ip in (d.get("ips") or []):
            return d.get("name") or k
    s = ip_scope(ip)
    return "unbekanntes Tailnet-Gerät" if s == "tailnet" else s


def in_nets(ip, nets):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for n in nets or []:
        try:
            if a in ipaddress.ip_network(n, strict=False):
                return True
        except ValueError:
            continue
    return False


# ---------- Status / Export ----------
def counts(c, days=7, now=None):
    since = int(now or time.time()) - days * 86400
    return dict(c.execute("select host, count(*) from alerts where ts>=? group by host", (since,)).fetchall())


def export(c, days=7, now=None):
    """JSON für agent.sh sentinel (pi-base holt so die Alarme von pi-services für Wochenbericht + Lebenszeichen)."""
    now = int(now or time.time())
    rows = c.execute("select id, ts, kind, key, sev, text from alerts where origin='local' and ts>=? order by id",
                     (now - days * 86400,)).fetchall()
    return {"host": host(), "now": now, "last_run": kv_get(c, "last_run"), "checks": kv_get(c, "checks", {}),
            "sender": sender()[1], "alerts": [dict(zip(("id", "ts", "kind", "key", "sev", "text"), r)) for r in rows]}


def status_text(c=None, now=None):
    """Kurzstand für /status eines Bots oder den Status-Branch."""
    c = c or db()
    now = int(now or time.time())
    lr = kv_get(c, "last_run")
    ago = f"vor {max(0, now - lr) // 60} Min" if lr else "nie"
    cnt = counts(c, 7, now)
    parts = [f"Sentinel: letzter Lauf {ago}", "Alarme 7 T: " + (", ".join(f"{h} {n}" for h, n in sorted(cnt.items())) or "0")]
    for name, st in sorted((kv_get(c, "checks", {}) or {}).items()):
        parts.append(f"{name} {st}")
    return " · ".join(parts)
