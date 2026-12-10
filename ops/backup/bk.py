#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Nächtliches Backup – Hilfsfunktionen (nur Standardbibliothek).

  bk.py stage <host> <staging-dir>   konsistente Kopie der Quellen dieses Hosts ins Staging
                                     (SQLite immer über die Backup-API, Sidecars -wal/-shm weg)
  bk.py verify <stand-dir>           MANIFEST vollständig? alle SQLite-Kopien integrity_check ok?
  bk.py rotate <host-dir> [--dry]    14 tägliche + 8 wöchentliche (Sonntag) behalten, Rest löschen
  bk.py notify <text>                Telegram (Admin-Bot, Thema System)
  bk.py status [root]                eine Statuszeile für ops/sync/status-pi-base.sh
  bk.py summary [root]               Kurzzeile (Größe, Anzahl Stände) für die Sonntagsmeldung
  bk.py fresh <stand-dir> [stunden]  Staging im Stand jünger als N Stunden (Standard 6) und ok?
  bk.py record <ok 0|1> <größe> [fehler...]   schreibt <root>/.last.json (für status)

Gelöscht wird nur: im Staging-Ziel (Spiegel der Quelle) und bei rotate Datumsordner YYYY-MM-DD
direkt im übergebenen Host-Ordner unter /srv/backup (bzw. BACKUP_ROOT).
"""
import datetime as dt
import fnmatch
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

HOME = Path.home()
SQLITE_MAGIC = b"SQLite format 3\x00"
SIDE = ("-wal", "-shm", "-journal")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ROOT = Path(os.environ.get("BACKUP_ROOT", "/srv/backup"))
KEEP_DAILY, KEEP_WEEKLY = 14, 8

# ---------------------------------------------------------------- Quellen je Host
# kind: dir (spiegeln) | file | docker_dir (docker cp, für root-600-Dateien) | cmd (Ausgabe als Datei)
# sqlite_fallback: Pfad -> (Container, Pfad im Container): falls der Host die DB nicht lesen kann
SSH_PUBLIC = ["*.pub", "authorized_keys", "known_hosts", "config"]   # private Schlüssel NIE


def spec(host):
    h = HOME
    common = [
        dict(kind="dir", src=h / ".config/homelab", dst="home/.config/homelab", optional=True),
        dict(kind="dir", src=h / ".ssh", dst="home/.ssh", include=SSH_PUBLIC),
        dict(kind="dir", src=h / ".homelab-state", dst="home/.homelab-state", exclude=["/status", "/lock"]),
        dict(kind="cmd", cmd=["crontab", "-l"], dst="crontab.txt"),
        dict(kind="cmd", cmd=["docker", "ps", "-a", "--format", "{{.Names}}\t{{.Image}}\t{{.Status}}"], dst="docker.txt"),
    ]
    data = [dict(kind="dir", src=h / n, dst=f"home/{n}", exclude=["*.lock"], optional=True)
            for n in ("sentinel-data", "security-data", "secreport-data", "admin-data", "lab-data")]
    if host == "pi-base":
        return common + data + [
            dict(kind="dir", src=h / "pi-base/kuma", dst="home/pi-base/kuma",
                 sqlite_fallback={"kuma.db": ("uptime-kuma", "/app/data/kuma.db")}),
            # AdGuardHome.yaml gehört root (600) -> über den Container holen; work/ (Statistik, Querylog) nicht
            dict(kind="docker_dir", container="adguard", path="/opt/adguardhome/conf", dst="home/pi-base/adguard/conf"),
        ]
    if host == "pi-services":
        return common + data
    raise SystemExit(f"unbekannter Host {host}")


# ---------------------------------------------------------------- SQLite
def is_sqlite(p):
    try:
        with open(p, "rb") as f:
            return f.read(16) == SQLITE_MAGIC
    except OSError:
        return False


def _wal_header(p):
    with open(p, "rb") as f:
        h = f.read(20)
    return len(h) == 20 and h[18] == 2


def _ro_uri(p, immutable=False):
    return "file:" + urllib.parse.quote(str(p)) + "?mode=ro" + ("&immutable=1" if immutable else "")


def sqlite_copy(src, dst):
    """Konsistente Kopie über die Online-Backup-API (Quelle nur lesend, App läuft weiter)."""
    src = Path(src)
    # WAL-Datei ohne -wal daneben = niemand schreibt gerade -> immutable, damit im Quellordner
    # nichts angelegt wird (sonst würde SQLite dort -shm/-wal erzeugen)
    imm = _wal_header(src) and not Path(str(src) + "-wal").exists()
    s = sqlite3.connect(_ro_uri(src, imm), uri=True, timeout=60)
    try:
        d = sqlite3.connect(str(dst))
        try:
            s.backup(d)          # pages=-1: ein Schritt -> ein Snapshot
        finally:
            d.close()
    finally:
        s.close()


def integrity(p):
    try:
        c = sqlite3.connect(_ro_uri(p, True), uri=True)
        try:
            r = [x[0] for x in c.execute("pragma integrity_check").fetchall()]
        finally:
            c.close()
    except sqlite3.Error as e:
        return f"{type(e).__name__}: {e}"
    return "ok" if r == ["ok"] else "; ".join(r[:3])


_PY_BACKUP = ("import sqlite3,sys\n"
              "s=sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True,timeout=60);d=sqlite3.connect(sys.argv[2])\n"
              "s.backup(d);d.close();s.close()\n")


def docker_sqlite_copy(container, cpath, dst):
    """Fallback: Backup-API im Container (dessen python3), dann docker cp heraus."""
    tmp = "/tmp/hl-backup.db"
    py = "python3"
    if subprocess.run(["docker", "exec", container, "sh", "-c", "command -v python3"], capture_output=True).returncode:
        py = "python"
    r = subprocess.run(["docker", "exec", "-i", container, py, "-", cpath, tmp], input=_PY_BACKUP.encode(),
                       capture_output=True, timeout=300)
    try:
        if r.returncode:
            raise RuntimeError(r.stderr.decode(errors="replace").strip()[-300:])
        r = subprocess.run(["docker", "cp", f"{container}:{tmp}", str(dst)], capture_output=True, timeout=300)
        if r.returncode:
            raise RuntimeError(r.stderr.decode(errors="replace").strip()[-300:])
    finally:
        subprocess.run(["docker", "exec", container, "rm", "-f", tmp], capture_output=True)


# ---------------------------------------------------------------- Spiegeln
def _match(rel, pats):
    base = rel.rsplit("/", 1)[-1]
    for p in pats:
        if p.startswith("/"):
            if fnmatch.fnmatch(rel, p[1:]):
                return True
        elif fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(base, p):
            return True
    return False


def _same(a, b):
    try:
        sa, sb = os.lstat(a), os.lstat(b)
    except FileNotFoundError:
        return False
    return sa.st_size == sb.st_size and int(sa.st_mtime) == int(sb.st_mtime)


def _place(tmp, dst, keep_if_equal=False):
    """tmp -> dst per rename (neue Inode: alte Stände bleiben unberührt). Gleicher Inhalt -> alte Datei
    behalten, damit rsync --link-dest sie wieder hart verlinkt."""
    if keep_if_equal and os.path.exists(dst) and _files_equal(tmp, dst):
        os.unlink(tmp)
        return
    os.replace(tmp, dst)


def _files_equal(a, b):
    if os.path.getsize(a) != os.path.getsize(b):
        return False
    with open(a, "rb") as fa, open(b, "rb") as fb:
        while True:
            x, y = fa.read(1 << 20), fb.read(1 << 20)
            if x != y:
                return False
            if not x:
                return True


class Report:
    def __init__(self):
        self.files, self.bytes, self.sqlite, self.errors, self.manifest = 0, 0, {}, [], []

    def add(self, rel, size, kind="f"):
        self.files += 1
        self.bytes += size
        self.manifest.append((rel, size, kind))

    def err(self, msg):
        self.errors.append(msg)


def mirror(src, dst, rep, prefix, exclude=(), include=None, sqlite_fallback=None):
    """Spiegelt src -> dst. Löscht nur innerhalb dst, was es in src (nach Filter) nicht gibt."""
    src, dst = Path(src), Path(dst)
    fb = sqlite_fallback or {}
    seen = set()
    dst.mkdir(parents=True, exist_ok=True)
    for root, dirs, files in os.walk(src, onerror=lambda e: rep.err(f"nicht lesbar: {e.filename}")):
        rr = os.path.relpath(root, src)
        rr = "" if rr == "." else rr + "/"
        keep = []
        for d in sorted(dirs):
            rel = rr + d
            if _match(rel, exclude):
                continue
            if os.path.islink(os.path.join(root, d)):
                files.append(d)          # Symlink auf Ordner: als Link sichern, nicht folgen
                continue
            keep.append(d)
            seen.add(rel)
            os.makedirs(dst / rel, exist_ok=True)
        dirs[:] = keep
        names = set(files)
        for f in sorted(files):
            rel = rr + f
            sp, dp = os.path.join(root, f), dst / rel
            if _match(rel, exclude) or (include is not None and not _match(rel, include)):
                continue
            if f.endswith(SIDE) and any(f[:-len(s)] in names for s in SIDE if f.endswith(s)):
                continue        # -wal/-shm/-journal: steckt in der Backup-API-Kopie
            seen.add(rel)
            try:
                if os.path.islink(sp):
                    if os.path.lexists(dp):
                        os.unlink(dp)
                    os.symlink(os.readlink(sp), dp)
                    continue
                if is_sqlite(sp) or (rel in fb and not os.access(sp, os.R_OK)):
                    tmp = str(dp) + ".bk-tmp"
                    try:
                        sqlite_copy(sp, tmp)
                    except (sqlite3.Error, OSError) as e:
                        if rel not in fb:
                            raise
                        if os.path.exists(tmp):
                            os.unlink(tmp)
                        docker_sqlite_copy(*fb[rel], tmp)
                        print(f"  {prefix}/{rel}: Host-Zugriff fehlgeschlagen ({e}) -> im Container gesichert")
                    res = integrity(tmp)
                    if res != "ok":
                        rep.err(f"{prefix}/{rel}: integrity_check {res}")
                    rep.sqlite[f"{prefix}/{rel}"] = res
                    _place(tmp, dp, keep_if_equal=True)
                    with_mode = os.stat(sp).st_mode & 0o777 if os.access(sp, os.R_OK) else 0o600
                    os.chmod(dp, with_mode)
                    rep.add(f"{prefix}/{rel}", os.path.getsize(dp), "sqlite")
                    continue
                if not _same(sp, dp):
                    tmp = str(dp) + ".bk-tmp"
                    shutil.copy2(sp, tmp)
                    _place(tmp, dp)
                rep.add(f"{prefix}/{rel}", os.path.getsize(dp))
            except Exception as e:  # eine kaputte Datei stoppt nicht das ganze Backup
                rep.err(f"{prefix}/{rel}: {type(e).__name__}: {e}")
                if dp.exists() or os.path.lexists(dp):
                    seen.add(rel)   # alte Kopie im Staging lieber behalten als löschen
        # Ordnerrechte übernehmen (z. B. 700)
        try:
            os.chmod(dst / rr if rr else dst, os.stat(root).st_mode & 0o777)
        except OSError:
            pass
    _prune(dst, seen)


def _prune(dst, seen):
    for root, dirs, files in os.walk(dst, topdown=False):
        rr = os.path.relpath(root, dst)
        rr = "" if rr == "." else rr + "/"
        for f in files:
            if rr + f not in seen:
                os.unlink(os.path.join(root, f))
        for d in dirs:
            p = os.path.join(root, d)
            if rr + d not in seen:
                if os.path.islink(p):
                    os.unlink(p)
                else:
                    shutil.rmtree(p)


def stage(host, sdir, items=None):
    sdir = Path(sdir)
    sdir.mkdir(parents=True, exist_ok=True)
    os.chmod(sdir, 0o700)
    rep = Report()
    produced = {"MANIFEST.tsv", ".stage-status.json"}
    for it in (items if items is not None else spec(host)):
        dst = sdir / it["dst"]
        produced.add(it["dst"].split("/")[0])
        try:
            k = it["kind"]
            if k == "dir":
                if not Path(it["src"]).is_dir():
                    if not it.get("optional"):
                        rep.err(f"fehlt: {it['src']}")
                    elif dst.exists():
                        shutil.rmtree(dst)
                    continue
                mirror(it["src"], dst, rep, it["dst"], it.get("exclude", ()), it.get("include"),
                       it.get("sqlite_fallback"))
            elif k == "file":
                dst.parent.mkdir(parents=True, exist_ok=True)
                if not _same(it["src"], dst):
                    shutil.copy2(it["src"], str(dst) + ".bk-tmp")
                    _place(str(dst) + ".bk-tmp", dst)
                rep.add(it["dst"], dst.stat().st_size)
            elif k == "docker_dir":
                with tempfile.TemporaryDirectory(dir=sdir) as t:
                    r = subprocess.run(["docker", "cp", f"{it['container']}:{it['path']}/.", t],
                                       capture_output=True, timeout=300)
                    if r.returncode:
                        raise RuntimeError(r.stderr.decode(errors="replace").strip()[-300:])
                    os.chmod(t, 0o700)
                    mirror(t, dst, rep, it["dst"])
            elif k == "cmd":
                r = subprocess.run(it["cmd"], capture_output=True, timeout=60)
                out = r.stdout if r.returncode == 0 else r.stdout + b"\n# exit %d\n" % r.returncode
                dst.parent.mkdir(parents=True, exist_ok=True)
                tmp = str(dst) + ".bk-tmp"
                Path(tmp).write_bytes(out)
                _place(tmp, dst, keep_if_equal=True)
                rep.add(it["dst"], dst.stat().st_size)
        except Exception as e:
            rep.err(f"{it['dst']}: {type(e).__name__}: {e}")
            produced.add(it["dst"].split("/")[0])
    # Staging-Wurzel: nur, was dieser Lauf erzeugt
    for p in sdir.iterdir():
        if p.name not in produced:
            shutil.rmtree(p) if p.is_dir() and not p.is_symlink() else p.unlink()
    man = sdir / "MANIFEST.tsv"
    man.write_text("".join(f"{r}\t{s}\t{k}\n" for r, s, k in sorted(rep.manifest)))
    st = dict(host=host, time=dt.datetime.now().isoformat(timespec="seconds"), ok=not rep.errors,
              files=rep.files, bytes=rep.bytes, sqlite=rep.sqlite, errors=rep.errors)
    (sdir / ".stage-status.json").write_text(json.dumps(st, ensure_ascii=False, indent=1))
    return st


# ---------------------------------------------------------------- Prüfen
def verify(stand):
    stand = Path(stand)
    errs, n, nsql = [], 0, 0
    man = stand / "MANIFEST.tsv"
    if not man.exists():
        return [f"MANIFEST fehlt in {stand}"], 0, 0
    for line in man.read_text().splitlines():
        rel, size, kind = line.split("\t")
        p = stand / rel
        n += 1
        if not p.exists():
            errs.append(f"fehlt: {rel}")
            continue
        if p.stat().st_size != int(size):
            errs.append(f"Größe: {rel}")
        if kind == "sqlite":
            nsql += 1
            r = integrity(p)
            if r != "ok":
                errs.append(f"integrity {rel}: {r}")
    st = json.loads((stand / ".stage-status.json").read_text()) if (stand / ".stage-status.json").exists() else {}
    errs += [f"Staging: {e}" for e in st.get("errors", [])]
    return errs, n, nsql


# ---------------------------------------------------------------- Rotation
def keep_set(dates, daily=KEEP_DAILY, weekly=KEEP_WEEKLY):
    """dates: Liste date. Behalten: die `daily` neuesten Stände + je Kalenderwoche einen (Sonntag,
    sonst der letzte Stand einer abgeschlossenen Woche) für die `weekly` neuesten Wochen.
    Fehlen Tage, bleiben entsprechend ältere Stände (nie „alles weg“, wenn Backups ausfallen)."""
    ds = sorted(set(dates), reverse=True)
    keep = set(ds[:daily])
    weeks = {}
    for d in ds:                       # neueste zuerst -> erster Treffer je Woche = letzter Tag der Woche
        weeks.setdefault(d.isocalendar()[:2], d)
    # laufende Woche ohne Sonntagsstand zählt noch nicht als Wochenstand (deckt „täglich“ ab)
    reps = [d for wk, d in weeks.items() if d.isoweekday() == 7 or (ds and wk != ds[0].isocalendar()[:2])]
    keep.update(sorted(reps, reverse=True)[:weekly])
    return keep


def rotate(hostdir, dry=False):
    hostdir = Path(hostdir).resolve()
    if ROOT.resolve() not in hostdir.parents:
        raise SystemExit(f"Abbruch: {hostdir} liegt nicht unter {ROOT}")
    stands = {}
    for p in hostdir.iterdir():
        if DATE_RE.match(p.name) and p.is_dir() and not p.is_symlink():
            try:
                stands[dt.date.fromisoformat(p.name)] = p
            except ValueError:
                pass
    keep = keep_set(stands)
    gone = []
    for d, p in sorted(stands.items()):
        if d not in keep:
            gone.append(p.name)
            if not dry:
                shutil.rmtree(p)
    # eigene Reste abgebrochener Läufe (älter als 1 Tag)
    for p in hostdir.iterdir():
        if re.match(r"^\.(incomplete|replaced)-\d{4}-\d{2}-\d{2}$", p.name) and time.time() - p.stat().st_mtime > 86400:
            gone.append(p.name)
            if not dry:
                shutil.rmtree(p)
    return gone


# ---------------------------------------------------------------- Meldungen
def notify(text):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "lib"))
    import hl
    try:
        return hl.telegram(text, "admin", "system")
    except Exception as e:
        print(f"Telegram fehlgeschlagen: {e}")
        return False


def du(p):
    r = subprocess.run(["du", "-sh", str(p)], capture_output=True, text=True)
    return r.stdout.split("\t")[0] if r.returncode == 0 else "?"


def stands(root, host):
    d = Path(root) / host
    return sorted(p.name for p in d.iterdir() if DATE_RE.match(p.name)) if d.is_dir() else []


def summary(root=ROOT):
    parts = [f"{h} {len(stands(root, h))} Stände" for h in ("pi-base", "pi-services")]
    return f"💾 Backup: {', '.join(parts)} · {du(root)} gesamt"


def status(root=ROOT):
    root = Path(root)
    f = root / ".last.json"
    if not f.exists():
        if not os.access(root, os.W_OK):
            return f"Backup: FEHLER – {root} nicht beschreibbar (einmal: sudo bash ~/homelab/ops/tools/backup-perms.sh)"
        return "Backup: noch kein Stand"
    j = json.loads(f.read_text())
    age = time.time() - j.get("epoch", 0)
    state = "OK" if j.get("ok") else "FEHLER: " + "; ".join(j.get("errors", []))[:200]
    if age > 26 * 3600:
        state = f"FEHLER: letzter Lauf vor {int(age // 3600)} h"
    return f"Backup: letzter Stand {j.get('time', '?')}, Größe {j.get('size', '?')}, {state}"


def fresh(stand, hours=6.0):
    f = Path(stand) / ".stage-status.json"
    if not f.exists():
        return False, "Staging-Status fehlt"
    j = json.loads(f.read_text())
    age = (dt.datetime.now() - dt.datetime.fromisoformat(j["time"])).total_seconds() / 3600
    if age > hours:
        return False, f"Staging veraltet (Stand {j['time']}, vor {age:.0f} h)"
    if not j.get("ok"):
        return False, "Staging mit Fehlern: " + "; ".join(j.get("errors", []))[:300]
    return True, f"Staging {j['time']} ok"


def record(root, ok, size, errors):
    j = dict(time=dt.datetime.now().strftime("%Y-%m-%d %H:%M"), epoch=time.time(), ok=ok, size=size,
             errors=errors, stands={h: len(stands(root, h)) for h in ("pi-base", "pi-services")})
    tmp = Path(root) / ".last.json.tmp"
    tmp.write_text(json.dumps(j, ensure_ascii=False, indent=1))
    os.replace(tmp, Path(root) / ".last.json")


def main(a):
    if not a:
        print(__doc__)
        return 2
    c = a[0]
    if c == "stage":
        st = stage(a[1], a[2])
        print(f"Staging {a[1]}: {st['files']} Dateien, {st['bytes'] // 1024} KB, SQLite: "
              + ", ".join(f"{k.split('/')[-1]}={v}" for k, v in st["sqlite"].items()))
        for e in st["errors"]:
            print("  FEHLER", e)
        return 0 if st["ok"] else 1
    if c == "verify":
        errs, n, nsql = verify(a[1])
        print(f"verify {a[1]}: {n} Dateien, {nsql} SQLite integrity ok" if not errs else
              f"verify {a[1]}: {len(errs)} Fehler: " + "; ".join(errs[:5]))
        return 1 if errs else 0
    if c == "rotate":
        gone = rotate(a[1], "--dry" in a)
        print(("würde löschen: " if "--dry" in a else "gelöscht: ") + (", ".join(gone) or "nichts"))
        return 0
    if c == "notify":
        notify(" ".join(a[1:]))
        return 0
    if c == "status":
        print(status(a[1] if len(a) > 1 else ROOT))
        return 0
    if c == "summary":
        print(summary(a[1] if len(a) > 1 else ROOT))
        return 0
    if c == "fresh":
        ok, msg = fresh(a[1], float(a[2]) if len(a) > 2 else 6.0)
        print(msg)
        return 0 if ok else 1
    if c == "record":
        record(ROOT, a[1] == "1", a[2], a[3:])
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
