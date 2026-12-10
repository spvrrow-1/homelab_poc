#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Offsite-Backup (restic -> Backblaze B2) – Hilfsfunktionen, nur Standardbibliothek.

  offsite.py summary <restic-backup-json-datei>   Kurzzeile aus der restic-Zusammenfassung (Snapshot, Zuwachs)
  offsite.py latest                               stdin: `restic snapshots --json` -> "<id> <zeit> <pfad>..."
  offsite.py compare <restore-ziel> <pfad>...     zurückgespielte Stände prüfen (MANIFEST, SQLite, Stichproben)
  offsite.py b2check                              stdin: Key-ID + App-Key (je eine Zeile) -> JSON-Prüfergebnis
  offsite.py record <ok 0|1> <text>               ~/backup-data/offsite.json schreiben
  offsite.py status                               eine Zeile für ops/sync/status-pi-base.sh
  offsite.py scrub                                stdin -> stdout, Secrets aus SCRUB_1..SCRUB_9 durch *** ersetzt

Gibt nie Secrets aus: Keys/Passwörter kommen nur über stdin oder Umgebung herein.
"""
import base64
import datetime as dt
import hashlib
import json
import os
import random
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bk  # noqa: E402  (verify, integrity)

DATA = Path(os.environ.get("OFFSITE_DATA", str(Path.home() / "backup-data")))
STATE = DATA / "offsite.json"
B2_API = os.environ.get("B2_API", "https://api.backblazeb2.com")
NEED_CAPS = ("listFiles", "readFiles", "writeFiles", "deleteFiles")
SAMPLES = 20


# ---------------------------------------------------------------- restic-Ausgaben
def human(n):
    n = float(n or 0)
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return (f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}").replace(".", ",")
        n /= 1024
    return "?"


def summary(path):
    """Letzte JSON-Zeile mit message_type=summary aus `restic backup --json`."""
    s = None
    for line in Path(path).read_text(errors="replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            j = json.loads(line)
        except ValueError:
            continue
        if j.get("message_type") == "summary":
            s = j
    if not s:
        return None
    sid = (s.get("snapshot_id") or "?")[:8]
    files = (s.get("files_new", 0) or 0) + (s.get("files_changed", 0) or 0)
    return dict(id=sid, added=human(s.get("data_added", 0)), files=files,
                total=s.get("total_files_processed", 0), bytes=human(s.get("total_bytes_processed", 0)))


def latest(snaps):
    """Neuester Snapshot aus `restic snapshots --json` (Liste)."""
    if not snaps:
        return None
    s = max(snaps, key=lambda x: x.get("time", ""))
    return dict(id=(s.get("short_id") or s.get("id", "?")[:8]), time=s.get("time", "?")[:16], paths=s.get("paths", []))


# ---------------------------------------------------------------- Restore-Test
def _sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def compare(target, paths, samples=SAMPLES, seed=None):
    """target: Restore-Ziel (restic legt absolute Pfade darunter ab). paths: gesicherte Stände.
    Prüft je Stand: MANIFEST vollständig + Größen, SQLite integrity_check (bk.verify), Stichproben:
    zufällige Dateien bitgleich mit dem Original, falls es lokal noch existiert."""
    rnd = random.Random(seed)
    errs, files, nsql, same, cmp_ = [], 0, 0, 0, 0
    for p in paths:
        r = Path(str(target) + p)
        if not r.is_dir():
            errs.append(f"fehlt im Restore: {p}")
            continue
        e, n, s = bk.verify(r)
        # Staging-Fehler stammen aus dem Originallauf (damals schon gemeldet), kein Restore-Problem
        errs += [f"{Path(p).parent.name}: {x}" for x in e if not x.startswith("Staging:")]
        files += n
        nsql += s
        man = r / "MANIFEST.tsv"
        rows = [ln.split("\t") for ln in man.read_text().splitlines()] if man.exists() else []
        for rel, _size, _kind in rnd.sample(rows, min(samples, len(rows))):
            orig, rest = Path(p) / rel, r / rel
            if not orig.is_file() or not rest.is_file():
                continue
            cmp_ += 1
            if _sha(orig) == _sha(rest):
                same += 1
            else:
                errs.append(f"anders als Original: {Path(p).parent.name}/{rel}")
    return dict(errors=errs, stands=len(paths), files=files, sqlite=nsql, compared=cmp_, same=same)


# ---------------------------------------------------------------- B2-Key prüfen
def _req(url, headers=None, body=None, timeout=20):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers or {}, method="POST" if data else "GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}


def parse_auth(j):
    """b2_authorize_account (v3 oder v4) -> (buckets[{id,name}] oder None = alle, caps, s3, api, account)."""
    st = (j.get("apiInfo") or {}).get("storageApi") or {}
    al = st.get("allowed") or {}
    caps = al.get("capabilities") or st.get("capabilities") or []
    if "buckets" in al:
        buckets = al.get("buckets")
    elif al.get("bucketId") or st.get("bucketId"):
        src = al if al.get("bucketId") else st
        buckets = [dict(id=src.get("bucketId"), name=src.get("bucketName"))]
    else:
        buckets = None
    return buckets, caps, st.get("s3ApiUrl"), st.get("apiUrl"), j.get("accountId")


def b2check(key_id, app_key):
    """Prüft einen B2-Application-Key. Ergebnis enthält nie Key-ID oder Key."""
    auth = base64.b64encode(f"{key_id}:{app_key}".encode()).decode()
    code, j, ver = 0, {}, None
    for v in ("v4", "v3"):
        code, j = _req(f"{B2_API}/b2api/{v}/b2_authorize_account", {"Authorization": "Basic " + auth})
        if code != 404:
            ver = v
            break
    if code != 200:
        return dict(ok=False, error=f"Key abgelehnt (HTTP {code}: {j.get('code', '')})")
    buckets, caps, s3, api, acc = parse_auth(j)
    if not buckets:
        return dict(ok=False, error="Key gilt für ALLE Buckets – bitte einen Key nur für den Backup-Bucket anlegen")
    if len(buckets) != 1 or not buckets[0].get("name"):
        return dict(ok=False, error=f"Key gilt für {len(buckets)} Buckets – bitte genau einen")
    miss = [c for c in NEED_CAPS if c not in caps]
    if miss:
        return dict(ok=False, error="Key-Rechte fehlen: " + ", ".join(miss) + " (Zugriff „Read and Write“ wählen)")
    if not s3:
        return dict(ok=False, error="keine S3-Adresse in der Antwort")
    res = dict(ok=True, bucket=buckets[0]["name"], endpoint=s3, region=s3.split("//")[-1].split(".")[1]
               if s3.count(".") >= 3 else "?", private=None, lifecycle=None, warnings=[])
    # Bucket-Typ und Lifecycle (braucht listBuckets; fehlt das, nur Hinweis)
    code, lb = _req(f"{api}/b2api/{ver}/b2_list_buckets", {"Authorization": j.get("authorizationToken", "")},
                    {"accountId": acc, "bucketName": res["bucket"]})
    bl = lb.get("buckets") or []
    if code == 200 and bl:
        b = bl[0]
        res["private"] = b.get("bucketType") == "allPrivate"
        rules = b.get("lifecycleRules") or []
        res["lifecycle"] = any((r.get("fileNamePrefix") or "") == "" and r.get("daysFromHidingToDeleting")
                               for r in rules)
        if not res["private"]:
            return dict(ok=False, error=f"Bucket ist nicht privat ({b.get('bucketType')}) – bitte auf Private stellen")
        if not res["lifecycle"]:
            res["warnings"].append("Lifecycle „Keep only the last version of the file“ fehlt: gelöschte Daten "
                                   "(prune) bleiben sonst als alte Versionen liegen und kosten weiter")
    else:
        res["warnings"].append("Bucket-Typ/Lifecycle nicht prüfbar (Recht listBuckets fehlt?) – bitte selbst prüfen")
    if not res["endpoint"].split("//")[-1].startswith("s3.eu-"):
        res["warnings"].append(f"Region {res['region']} liegt nicht in der EU (geht trotzdem)")
    return res


# ---------------------------------------------------------------- Status
def record(ok, text):
    DATA.mkdir(parents=True, exist_ok=True)
    j = dict(time=dt.datetime.now().strftime("%Y-%m-%d %H:%M"), epoch=time.time(), ok=ok, text=text)
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(j, ensure_ascii=False))
    os.replace(tmp, STATE)


def status():
    if not STATE.exists():
        return "Offsite: noch kein Lauf"
    j = json.loads(STATE.read_text())
    age = time.time() - j.get("epoch", 0)
    st = "OK" if j.get("ok") else "FEHLER"
    if j.get("ok") is None:
        st = "inaktiv"
    if j.get("ok") and age > 8 * 86400:
        st = f"FEHLER: letzter Lauf vor {int(age // 86400)} Tagen"
    return f"Offsite: {j.get('time', '?')} {st} – {j.get('text', '')}"[:300]


def scrub(text, env=os.environ):
    for i in range(1, 10):
        s = env.get(f"SCRUB_{i}")
        if s and len(s) >= 4:
            text = text.replace(s, "***")
    return text


def main(a):
    if not a:
        print(__doc__)
        return 2
    c = a[0]
    if c == "summary":
        s = summary(a[1])
        if not s:
            print("keine Zusammenfassung")
            return 1
        print(s['id'], s['added'].replace(' ', '_'), s['files'], s['total'], s['bytes'].replace(' ', '_'))
        return 0
    if c == "latest":
        s = latest(json.loads(sys.stdin.read() or "[]"))
        if not s or not s["paths"]:
            print("kein Snapshot")
            return 1
        print(s["id"], s["time"], *s["paths"])
        return 0
    if c == "compare":
        r = compare(a[1], a[2:])
        print(json.dumps(r, ensure_ascii=False))
        return 1 if r["errors"] or not r["files"] else 0
    if c == "b2check":
        lines = sys.stdin.read().splitlines() + ["", ""]
        r = b2check(lines[0].strip(), lines[1].strip())
        print(json.dumps(r, ensure_ascii=False))
        return 0 if r.get("ok") else 1
    if c == "record":
        record({"1": True, "0": False}.get(a[1]), " ".join(a[2:]))
        return 0
    if c == "status":
        print(status())
        return 0
    if c == "scrub":
        sys.stdout.write(scrub(sys.stdin.read()))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
