#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Sentinel – Mini-SIEM für zwei Raspberry Pis. Alarme sofort ins Telegram-Thema security (Fallback System).

  sentinel.py run [--dry]        alle Prüfungen (cron jede Minute); --dry: nichts senden, nur Basis anlegen
  sentinel.py status             Kurzstand (eine Zeile)
  sentinel.py export             JSON der letzten 7 Tage (für ops/admin/agent.sh sentinel -> pi-base)
  sentinel.py allow <key> [h]    Quelle freigeben, z. B. allow ssh:100.64.0.20 24
  sentinel.py alerts [n]         letzte Alarme
  sentinel.py simulate [h]       Fehlalarm-Probe: Journal der letzten h Stunden prüfen, nichts senden
  sentinel.py ok <id>            „✅ war ich“ für Alarm <id> (agent.sh sentinel ok <id>, Knopf auf pi-services-Alarmen)
  sentinel.py accept <datei>...  eigene Änderung an überwachten Dateien übernehmen (setsecret.sh), kein Alarm

pi-base: Host + Tailscale (lokal jede Minute, API alle 5 Min) + AdGuard + pi-services-Abgleich; pi-services: nur Host.
Köder-Ports laufen getrennt (honeypot.py)."""
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core  # noqa: E402
import hostwatch  # noqa: E402

REMOTES = core.REMOTES
REMOTE_KEY = core.REMOTE_KEY


def is_main():
    return core.host() == "pi-base"


def import_remote(r, name, data):
    """Alarme eines anderen Pis übernehmen (Wochenbericht zählt alle) + Lebenszeichen prüfen."""
    n = 0
    for a in data.get("alerts") or []:
        cur = r.c.execute("insert or ignore into alerts(ts, host, kind, key, sev, text, sent, origin, remote_id) "
                          "values(?,?,?,?,?,?,1,'remote',?)",
                          (int(a["ts"]), name, a.get("kind"), a.get("key"), a.get("sev"), a.get("text"), int(a["id"])))
        n += cur.rowcount
    r.c.commit()
    lr = data.get("last_run") or 0
    stale = r.now - lr > 900
    was = core.kv_get(r.c, f"remote_stale:{name}", False)
    if stale and not was:
        r.alert("remote", f"remote:{name}:stale", f"Wächter auf {name} läuft nicht "
                + (f"(letzter Lauf vor {(r.now - lr) // 60} Min)" if lr else "(noch nie gelaufen)"), sev="⚠️")
    core.kv_set(r.c, f"remote_stale:{name}", stale)
    return n, stale


def check_remotes(r):
    last = core.kv_get(r.c, "remote_last", 0) or 0
    if r.now - last < 280 and not r.dry:
        return core.kv_get(r.c, "checks", {}).get("pi-services", "?")
    out = []
    for name, target in REMOTES.items():
        try:
            p = subprocess.run(["ssh", "-i", str(REMOTE_KEY), "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                                target, "sentinel"], capture_output=True, text=True, timeout=60)
            data = json.loads(p.stdout or "{}")
        except (OSError, ValueError, subprocess.TimeoutExpired) as e:
            out.append(f"nicht erreichbar ({type(e).__name__})")
            continue
        if data.get("error") or "alerts" not in data:
            out.append(data.get("error") or (p.stdout or p.stderr).strip()[:60] or "keine Antwort")
            continue
        n, stale = import_remote(r, name, data) if not r.dry else (0, False)
        lr = data.get("last_run")
        out.append(f"letzter Lauf vor {(r.now - lr) // 60} Min" if lr else "noch nie gelaufen")
        if data.get("checks", {}).get("journal", "ok") != "ok":
            out.append("Journal nicht lesbar")
        if data.get("sender") != "security":
            out.append(f"sendet über {data.get('sender') or 'keinen Bot'} (Security-Token fehlt dort)")
    if not r.dry:
        core.kv_set(r.c, "remote_last", r.now)
    return " · ".join(out)


def step(st, name, fn):
    try:
        res = fn()
        st[name] = res if isinstance(res, str) else "ok"
        return res
    except Exception as e:
        st[name] = f"Fehler {type(e).__name__}: {str(e)[:80]}"
        return None


def run(dry=False, c=None, now=None):
    t0 = time.time()
    c = c or core.db()
    r = core.Run(c, dry=dry, now=now)
    st = {}
    import tswatch
    peer = set()
    if is_main():
        res = step(st, "tailscale", lambda: tswatch.check_local(r))
        if res:
            st["tailscale"], peer = res
    else:   # Geräteliste nur für Namen; neue Geräte meldet pi-base
        res = step(st, "tailscale", lambda: tswatch.check_local(r, quiet=True))
        if res:
            st["tailscale"], peer = res
    hs = step(st, "host", lambda: hostwatch.run(r, peer))
    if isinstance(hs, dict):
        st.update(hs)
        st["host"] = "ok"
    if is_main():
        import adguard
        step(st, "tailscale-api", lambda: tswatch.check_api(r))
        step(st, "adguard", lambda: adguard.check(r))
        step(st, "pi-services", lambda: check_remotes(r))
    if not dry:
        core.flush(c, r.cfg)
        core.kv_set(c, "last_run", r.now)
        core.kv_set(c, "checks", st)
    st["_dauer_s"] = round(time.time() - t0, 2)
    return r, st


def simulate(hours=24):
    """Fehlalarm-Probe: Journal der letzten <hours> h durch die Regeln schicken, ohne zu senden oder zu speichern.
    -> (Anzahl Journal-Einträge, {text: anzahl})"""
    real = core.db()
    mem = core.db(":memory:")
    for k, v in core.known(real, "ts_device").items():
        core.put_known(mem, "ts_device", k, v)
    r = core.Run(mem, dry=True)
    args = ["journalctl", "--no-pager", "-o", "json", "--since", f"-{int(hours)}h"] + \
        [x for i in hostwatch.IDS for x in ("-t", i)]
    rc, out, _ = hostwatch.sh(args, 120)
    entries = []
    for line in out.splitlines():
        try:
            entries.append(json.loads(line))
        except ValueError:
            pass
    homes = [str(Path.home())]
    import io
    import contextlib
    with contextlib.redirect_stdout(io.StringIO()):
        hostwatch.handle_journal(r, entries, homes)
    agg = {}
    for _, text in r.raised:
        agg[text] = agg.get(text, 0) + 1
    return len(entries), agg


def main(argv):
    cmd = argv[1] if len(argv) > 1 else "run"
    if cmd == "run":
        dry = "--dry" in argv
        r, st = run(dry=dry)
        if dry or "-v" in argv:
            for k, v in st.items():
                print(f"{k}: {v}")
            print(f"Alarme in diesem Lauf: {len(r.raised)}")
        return 0
    if cmd == "status":
        print(core.status_text())
        return 0
    if cmd == "export":
        print(json.dumps(core.export(core.db()), ensure_ascii=False))
        return 0
    if cmd == "allow" and len(argv) >= 3:
        h = float(argv[3]) if len(argv) > 3 else core.config()["allow_hours"]
        core.allow(core.db(), argv[2], h, "manuell")
        print(f"✅ {argv[2]} {h:g} h still")
        return 0
    if cmd == "simulate":
        n, agg = simulate(float(argv[2]) if len(argv) > 2 else 24)
        print(f"{n} Journal-Einträge (sshd/sudo/su/login) geprüft -> {sum(agg.values())} Alarme "
              f"({len(agg)} verschiedene; Entprellung nicht eingerechnet)")
        for text, k in sorted(agg.items(), key=lambda x: -x[1])[:12]:
            print(f"  {k}× {text}")
        return 0
    if cmd == "ok" and len(argv) == 3 and argv[2].isdigit():
        print(core.allow_alert(core.db(), argv[2]))
        return 0
    if cmd == "accept" and len(argv) >= 3:
        print(hostwatch.accept_files(core.db(), argv[2:]))
        return 0
    if cmd == "alerts":
        n = int(argv[2]) if len(argv) > 2 else 20
        for ts, h, sev, text, rep in core.db().execute(
                "select ts, host, sev, text, repeats from alerts order by ts desc limit ?", (n,)):
            print(time.strftime("%d.%m. %H:%M", time.localtime(ts)), sev, h, text, f"(+{rep})" if rep else "")
        return 0
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
