# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Tailscale-Wächter (pi-base).
Lokal (jede Minute, ohne Secret): `tailscale status --json` -> neue Geräte, Namen für IPs, PeerAPI-Ports.
API (alle 5 Min, nur mit ~/.config/homelab/tailscale.env, OAuth-Client nur lesend): Geräte inkl. Key-Ablauf,
Nutzer, Policy-Datei (ACL), Einstellungen, Konfigurations-Audit-Log. Erste Runde = Basis, kein Alarm."""
import hashlib
import json
import os
import subprocess
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

import core

API = "https://api.tailscale.com/api/v2"
ENV = core.hl.CONF / "tailscale.env"
TOKEN_FILE = core.DATA / "ts_token.json"


# ---------- lokal ----------
def local_status():
    try:
        p = subprocess.run(["tailscale", "status", "--json"], capture_output=True, text=True, timeout=20)
        return json.loads(p.stdout) if p.returncode == 0 else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def dev_name(host, dns):
    """Gerätename: Tailscale-DNS-Name ('phone'), wenn der Hostname nichtssagend ist (iOS meldet 'localhost')."""
    host, label = (host or "").strip(), (dns or "").split(".")[0]
    if label and host.lower() in ("", "localhost", "localhost.localdomain"):
        return label
    return host or label or "?"


def local_devices(st):
    """status --json -> {stableID: {name, os, ips, user}} (inkl. Self)"""
    users = {str(k): v.get("LoginName", "") for k, v in (st.get("User") or {}).items()}
    out = {}
    for n in [st.get("Self") or {}] + list((st.get("Peer") or {}).values()):
        sid = n.get("ID") or n.get("PublicKey")
        if not sid:
            continue
        out[sid] = {"name": dev_name(n.get("HostName"), n.get("DNSName")),
                    "os": n.get("OS", ""), "ips": n.get("TailscaleIPs") or [],
                    "user": users.get(str(n.get("UserID")), "")}
    return out


def peerapi_ports(st):
    out = set()
    for u in (st.get("Self") or {}).get("PeerAPIURL") or []:
        port = urllib.parse.urlsplit(u).port
        if port:
            out.add(str(port))
    return out


def merge_device(r, sid, d, quiet=False):
    """Gerät in known(ts_device) eintragen/aktualisieren; neu (nach Basis, nicht quiet) -> Alarm.
    Gleiche Tailscale-IP = gleiches Gerät (falls lokale und API-ID je anders aussehen)."""
    known = core.known(r.c, "ts_device")
    if sid not in known:
        for k, v in known.items():
            if set(v.get("ips") or []) & set(d.get("ips") or []):
                sid = k
                break
    old = known.get(sid)
    first = not r.baseline("ts_devices")
    if old is None and not first and not quiet:
        r.alert("tailscale", f"tsdev:{sid}", f"neues Tailscale-Gerät {d.get('name')} ({d.get('os') or '?'}"
                + (f", {d['user']}" if d.get("user") else "") + ")")
    if r.may_write("ts_devices"):
        v = dict(old or {})
        v.update({k: x for k, x in d.items() if x not in (None, "", [])})
        v["new_since"] = (old or {}).get("new_since") or (0 if first or quiet else r.now)
        core.put_known(r.c, "ts_device", sid, v, r.now)
        r.c.commit()
    return sid, old


def check_local(r, quiet=False):
    st = local_status()
    if not st:
        return "tailscale status nicht lesbar", set()
    devs = local_devices(st)
    for sid, d in devs.items():
        merge_device(r, sid, d, quiet=quiet)
    r.mark_base("ts_devices")
    return f"{len(devs)} Geräte", peerapi_ports(st)


# ---------- API ----------
def creds():
    d = {}
    try:
        for line in ENV.read_text().splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                d[k.strip()] = v.strip().strip('"')
    except OSError:
        return None
    return (d["TS_CLIENT_ID"], d["TS_CLIENT_SECRET"]) if d.get("TS_CLIENT_ID") and d.get("TS_CLIENT_SECRET") else None


def token(cid, secret, now=None, fetch=None):
    """Access-Token (1 h gültig) zwischenspeichern: sonst stünde alle 5 Min eine Token-Erstellung im Audit-Log."""
    now = int(now or time.time())
    try:
        t = json.loads(TOKEN_FILE.read_text())
        if t.get("cid") == cid and t.get("exp", 0) > now + 120:
            return t["tok"]
    except (OSError, ValueError):
        pass
    data = urllib.parse.urlencode({"client_id": cid, "client_secret": secret, "grant_type": "client_credentials"}).encode()
    resp = fetch(data) if fetch else json.load(urllib.request.urlopen(f"{API}/oauth/token", data=data, timeout=20))
    tok = resp["access_token"]
    TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
    old = os.umask(0o077)
    try:
        TOKEN_FILE.write_text(json.dumps({"cid": cid, "tok": tok, "exp": now + int(resp.get("expires_in", 3600))}))
    finally:
        os.umask(old)
    return tok


def get(tok, path, accept="application/json"):
    req = urllib.request.Request(f"{API}{path}", headers={"Authorization": f"Bearer {tok}", "Accept": accept})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode())


def parse_time(s):
    """RFC3339 mit bis zu 9 Nachkommastellen -> Unix-Zeit (int) oder None."""
    if not s or s.startswith("0001-"):
        return None
    s = s.replace("Z", "+00:00")
    if "." in s:
        head, rest = s.split(".", 1)
        frac = "".join(ch for ch in rest if ch.isdigit())
        tz = rest[len(frac):]
        s = f"{head}.{frac[:6]}{tz}"
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return int(d.timestamp())


def api_device(d):
    return {"name": dev_name(d.get("hostname"), d.get("name")), "os": d.get("os", ""),
            "ips": d.get("addresses") or [], "user": d.get("user", ""),
            "key_expiry_disabled": bool(d.get("keyExpiryDisabled")), "expires": parse_time(d.get("expires")),
            "authorized": d.get("authorized", True)}


def device_findings(old, new, now):
    """Vergleich eines Geräts (API-Sicht) -> [(sev, key_suffix, text)]"""
    out = []
    n = new.get("name")
    if old is not None and old.get("key_expiry_disabled") is False and new["key_expiry_disabled"]:
        out.append(("⚠️", "kexp-off", f"Key-Ablauf deaktiviert: {n}"))
    if not new["key_expiry_disabled"] and new.get("expires") and new["expires"] < now:
        out.append(("⚠️", f"expired:{new['expires']}", f"Tailscale-Key abgelaufen: {n}"))
    if new.get("authorized") is False:
        out.append(("🚨", "unauth", f"Gerät {n} wartet auf Freigabe (nicht freigeben, wenn unbekannt)"))
    return out


def audit_relevant(e, client_id, ignore):
    t = e.get("target") or {}
    blob = json.dumps(e)
    if client_id and client_id in blob and "TOKEN" in (t.get("type") or "").upper():
        return False      # eigener Token-Abruf von Sentinel
    if (t.get("property") or "") in ignore and (e.get("origin") or "").upper() == "NODE":
        return False
    return True


def audit_line(e):
    t = e.get("target") or {}
    a = e.get("actor") or {}
    what = " ".join(x for x in (e.get("action"), t.get("type"), t.get("name"), t.get("property")) if x)
    who = a.get("loginName") or a.get("displayName") or a.get("type") or "?"
    return f"{what} von {who}"


def check_api(r):
    c = creds()
    if not c:
        return "aus (kein Secret: bash ~/homelab/ops/tools/setsecret.sh tailscale)"
    last = core.kv_get(r.c, "ts_api_last", 0) or 0
    if r.now - last < 280 and not r.dry:
        return core.kv_get(r.c, "checks", {}).get("tailscale-api", "ok")
    tok = token(*c)
    first = not r.baseline("ts_api")
    out = []
    # Geräte
    devs = get(tok, "/tailnet/-/devices?fields=all").get("devices") or []
    flags_old = core.known(r.c, "ts_flag")
    flags = {}
    for d in devs:
        nd = api_device(d)
        sid, old = merge_device(r, d.get("nodeId") or str(d.get("id")), nd, quiet=first)
        for sev, suf, text in device_findings(old if old and "key_expiry_disabled" in old else None, nd, r.now):
            flags[f"{sid}:{suf}"] = 1
            if not first and f"{sid}:{suf}" not in flags_old:      # je Zustand nur einmal melden
                r.alert("tailscale", f"tsdev:{sid}:{suf}", text, sev=sev)
    r.mark_base("ts_devices")
    if r.may_write("ts_api"):
        r.c.execute("delete from known where kind='ts_flag'")
        for k in flags:
            core.put_known(r.c, "ts_flag", k, 1, r.now)
        r.c.commit()
    out.append(f"{len(devs)} Geräte")
    kexp = sorted(api_device(d)["name"] for d in devs if d.get("keyExpiryDisabled"))
    # Nutzer
    users = get(tok, "/tailnet/-/users").get("users") or []
    cur = {u["id"]: {"login": u.get("loginName"), "role": u.get("role"), "status": u.get("status")} for u in users if u.get("id")}
    old_u = core.known(r.c, "ts_user")
    if not first:
        for uid, u in cur.items():
            o = old_u.get(uid)
            if o is None:
                r.alert("tailscale", f"tsuser:{uid}", f"neuer Tailscale-Nutzer {u['login']} ({u['role']})")
            elif (o.get("role"), o.get("status")) != (u["role"], u["status"]):
                r.alert("tailscale", f"tsuser:{uid}:{u['role']}:{u['status']}",
                        f"Tailscale-Nutzer {u['login']}: {o.get('role')}/{o.get('status')} → {u['role']}/{u['status']}")
    if r.may_write("ts_api"):
        for uid, u in cur.items():
            core.put_known(r.c, "ts_user", uid, u, r.now)
        r.c.commit()
    # Policy-Datei + Einstellungen (nur Hash bzw. Feldvergleich, Inhalt nie in Meldungen)
    for name, path, label in (("acl", "/tailnet/-/acl", "ACL/Policy-Datei geändert"),
                              ("settings", "/tailnet/-/settings", None)):
        try:
            data = get(tok, path)
        except Exception as e:
            out.append(f"{name}: {getattr(e, 'code', type(e).__name__)}")
            continue
        old = core.kv_get(r.c, f"ts_{name}")
        if name == "acl":
            h = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
            if old and old != h and not first:
                r.alert("tailscale", f"tsacl:{h[:12]}", label)
            r.set("ts_api", f"ts_{name}", h)
        else:
            if old and not first:
                for k in sorted(set(old) | set(data)):
                    if old.get(k) != data.get(k):
                        r.alert("tailscale", f"tsset:{k}:{data.get(k)}", f"Tailscale-Einstellung {k}: {old.get(k)} → {data.get(k)}")
            r.set("ts_api", f"ts_{name}", data)
            if data.get("devicesApprovalOn") is False:
                out.append("Geräte-Freigabe aus")
    # Audit-Log seit letztem Lauf
    try:
        since = core.kv_get(r.c, "ts_audit_since") or r.now - 300
        q = urllib.parse.urlencode({"start": datetime.fromtimestamp(since, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                    "end": datetime.fromtimestamp(r.now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})
        logs = get(tok, f"/tailnet/-/logging/configuration?{q}").get("logs") or []
        seen = set(core.kv_get(r.c, "ts_audit_seen", []) or [])
        fresh = [e for e in logs if json.dumps(e, sort_keys=True) not in seen]
        lines = [audit_line(e) for e in fresh if audit_relevant(e, c[0], r.cfg["audit_ignore"])]
        if lines and not first:
            h = hashlib.sha256("\n".join(lines).encode()).hexdigest()[:12]
            r.alert("tailscale", f"tsaudit:{h}", "Tailscale-Änderung: " + "; ".join(lines[:6])
                    + (f" (+{len(lines) - 6})" if len(lines) > 6 else ""), sev="⚠️")
        r.set("ts_api", "ts_audit_seen", [json.dumps(e, sort_keys=True) for e in logs][-200:])
        r.set("ts_api", "ts_audit_since", r.now - 60)    # 1 Min Überlappung, Doppelte über ts_audit_seen
        out.append(f"Audit {len(logs)}")
    except Exception as e:
        out.append(f"Audit: {getattr(e, 'code', type(e).__name__)}")
    r.mark_base("ts_api")
    r.set("ts_api", "ts_api_last", r.now)
    if kexp:
        out.append("Key-Ablauf aus: " + ", ".join(kexp))
    return " · ".join(out)
