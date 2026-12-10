# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""AdGuard-Wächter (pi-base, jede Minute, nur lesend über die API auf der Tailscale-IP).
Meldung bei DNS-Anfragen an Malware-/Phishing-/C2-Domains (Safe Browsing oder Treffer aus einer Sicherheits-
Blockliste) und bei neuen DNS-Clients, die kein bekanntes Tailscale-Gerät sind.
- blockiert   -> ⚠️, je registrierbarer Domain (eTLD+1) über alle Geräte/Subdomains höchstens 1× je 24 h;
                 Wiederholungen zählen nur still mit (alerts.repeats, /alarme). Knopf „✅ kenne ich“ = dauerhaft still.
- NICHT blockiert (Allowlist-Regel o. Ä. schlägt die Sicherheitsliste) -> 🚨.
Zugang: ~/.config/homelab/adguard.env (ADGUARD_URL, ADGUARD_USER, ADGUARD_PASS) – bash ~/homelab/ops/tools/setsecret.sh adguard"""
import base64
import json
import re
import urllib.parse
import urllib.request
from datetime import datetime, timezone

import core

ENV = core.hl.CONF / "adguard.env"
SEC_WORDS = re.compile(r"malware|malicious|phish|threat|scam|c2\b|botnet|ransom|urlhaus|stalkerware|"
                       r"cryptojack|nocoin|badware|hacked|fraud|spyware|tif\b|security", re.I)
SEC_REASONS = {"FilteredSafeBrowsing"}
DNS_DEDUPE_S = 24 * 3600


def client_name(c, ip, e):
    """Tailnet-IPs per Tailscale-Gerätename (AdGuard meldet dort oft nur 'localhost'), sonst AdGuard-Name."""
    if core.ip_scope(ip) == "tailnet":
        return core.ip_name(c, ip)
    n = ((e or {}).get("client_info") or {}).get("name") or ""
    return n if n and n.lower() not in ("localhost", "localhost.localdomain") else core.ip_name(c, ip)


def creds():
    d = {}
    try:
        for line in ENV.read_text().splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                d[k.strip()] = v.strip()
    except OSError:
        return None
    if not (d.get("ADGUARD_USER") and d.get("ADGUARD_PASS")):
        return None
    return d.get("ADGUARD_URL") or f"http://{core.HONEYPOT_IP}", d["ADGUARD_USER"], d["ADGUARD_PASS"]


def get(cr, path):
    url, u, p = cr
    auth = base64.b64encode(f"{u}:{p}".encode()).decode()
    req = urllib.request.Request(url.rstrip("/") + path, headers={"Authorization": f"Basic {auth}"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode())


def ts(s):
    """AdGuard-Zeit (RFC3339, bis 9 Nachkommastellen) -> float"""
    if not s:
        return 0.0
    m = re.match(r"(.*?T\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)?$", s)
    if not m:
        return 0.0
    d = datetime.fromisoformat(m[1] + ((m[3] or "+00:00").replace("Z", "+00:00")))
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.timestamp() + (float("0." + m[2]) if m[2] else 0.0)


def security_lists(filters):
    """filtering/status['filters'] -> {id: name} der Listen mit Sicherheitsbezug (Name/URL)."""
    return {f["id"]: f.get("name", "") for f in filters or []
            if SEC_WORDS.search(f.get("name", "") + " " + f.get("url", ""))}


def classify(e, sec_ids):
    """Querylog-Eintrag -> (Name der Sicherheitsquelle, blockiert?) oder (None, None)."""
    reason = e.get("reason", "")
    if reason in SEC_REASONS:
        return "Safe Browsing", True
    for rule in e.get("rules") or []:
        fid = rule.get("filter_list_id")
        if fid in sec_ids and (reason.startswith("Filtered") or reason.startswith("NotFiltered")):
            return sec_ids[fid], reason.startswith("Filtered")
    return None, None


def fetch_log(cr, last, pages=5):
    """Neue Einträge (neueste zuerst von der API) seit last -> Liste alt->neu."""
    out, older = [], None
    for _ in range(pages):
        q = {"limit": 500}
        if older:
            q["older_than"] = older
        data = get(cr, "/control/querylog?" + urllib.parse.urlencode(q))
        rows = data.get("data") or []
        new = [e for e in rows if ts(e.get("time")) > last]
        out += new
        if not rows or len(new) < len(rows) or not data.get("oldest"):
            break
        older = data["oldest"]
    return sorted(out, key=lambda e: ts(e.get("time")))


def check(r):
    cr = creds()
    if not cr:
        return "aus (kein Zugang: bash ~/homelab/ops/tools/setsecret.sh adguard)"
    first = not r.baseline("adguard")
    last = core.kv_get(r.c, "ag_last") or (r.now - 120.0)
    sec_ids = security_lists(get(cr, "/control/filtering/status").get("filters"))
    entries = fetch_log(cr, float(last))
    clients = core.known(r.c, "dns_client")
    hits = 0
    for e in entries:
        ip = e.get("client", "")
        name = client_name(r.c, ip, e)
        if ip and ip not in clients:
            clients[ip] = 1
            if r.may_write("adguard"):
                core.put_known(r.c, "dns_client", ip, {"name": name}, r.now)
            if not first:
                dev = next((v for v in core.known(r.c, "ts_device").values() if ip in (v.get("ips") or [])), None)
                if dev is None:
                    r.alert("adguard", f"dnsnew:{ip}", f"DNS-Anfragen von unbekanntem Gerät {ip} ({name})")
                elif dev.get("new_since") and r.now - dev["new_since"] < 86400:
                    r.alert("adguard", f"dnsnew:{ip}", f"neues Gerät {dev.get('name')} ({ip}) nutzt DNS", sev="⚠️")
        src, blocked = classify(e, sec_ids)
        if src and not first:
            hits += 1
            dom = ((e.get("question") or {}).get("name") or "?").rstrip(".").lower()
            reg = core.reg_domain(dom)
            sub = f" · {dom}" if dom != reg else ""
            if blocked:
                r.alert("adguard", f"dnssec:{reg}", f"gefährliche Domain {reg} blockiert ({src}) · {name} ({ip}){sub}",
                        sev="⚠️", allow_key=f"domain:{reg}", dedupe_s=DNS_DEDUPE_S)
            else:
                r.alert("adguard", f"dnsopen:{reg}", f"gefährliche Domain {reg} NICHT blockiert ({src}) · {name} ({ip}){sub}",
                        allow_key=f"domain:{reg}")
    r.c.commit()
    if entries:
        r.set("adguard", "ag_last", max(ts(e.get("time")) for e in entries))
    elif first:
        r.set("adguard", "ag_last", float(r.now))
    r.mark_base("adguard")
    lists = ", ".join(sorted(sec_ids.values())) or "keine (Empfehlung siehe README)"
    return f"ok · {len(clients)} Clients · Sicherheitslisten: {lists}"
