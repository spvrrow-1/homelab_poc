# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
import datetime as dt
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))
import bk

D = dt.date


class Rotation(unittest.TestCase):
    def test_lange_reihe(self):
        end = D(2026, 11, 29)                       # Sonntag
        days = [end - dt.timedelta(i) for i in range(120)]
        k = bk.keep_set(days)
        daily = set(days[:14])
        sundays = {d for d in days if d.isoweekday() == 7}
        self.assertTrue(daily <= k)
        newest8 = sorted(sundays, reverse=True)[:8]
        self.assertTrue(set(newest8) <= k)
        # 14 tägliche (davon 2 Sonntage) + 6 ältere Sonntage
        self.assertEqual(len(k), 14 + 6)
        self.assertEqual(min(k), newest8[-1])

    def test_luecken_alles_behalten(self):
        ds = [D(2026, 1, 5), D(2026, 3, 1), D(2026, 11, 26)]
        self.assertEqual(bk.keep_set(ds), set(ds))

    def test_woche_ohne_sonntag_letzter_tag(self):
        # Woche ohne Sonntagsstand: der letzte Stand dieser Woche zählt als Wochenstand
        days = [D(2026, 11, 26) - dt.timedelta(i) for i in range(60)]
        days = [d for d in days if d != D(2026, 10, 25)]   # Sonntag fehlt
        k = bk.keep_set(days)
        self.assertIn(D(2026, 10, 24), k)

    def test_ausfall_alte_staende_bleiben(self):
        # Backups ausgefallen: die letzten 14 Stände sind alt -> trotzdem nichts davon löschen
        days = [D(2026, 1, 31) - dt.timedelta(i) for i in range(30)]
        k = bk.keep_set(days)
        self.assertTrue(set(days[:14]) <= k)

    def test_rotate_loescht_nur_datumsordner(self):
        root = Path(tempfile.mkdtemp())
        old = bk.ROOT
        bk.ROOT = root
        try:
            h = root / "pi-base"
            h.mkdir()
            start = D(2026, 6, 1)
            for i in range(100):
                (h / (start + dt.timedelta(i)).isoformat()).mkdir()
                (h / (start + dt.timedelta(i)).isoformat() / "x").write_text("x")
            (h / "notizen").mkdir()
            (h / "2025-01-01.txt").write_text("x")
            (h / "2025-13-01").mkdir()                       # kein gültiges Datum
            other = Path(tempfile.mkdtemp())
            (h / "2025-01-02").symlink_to(other)             # Symlink nie anfassen
            dry = bk.rotate(h, dry=True)
            self.assertEqual(len(list(h.iterdir())), 104)
            gone = bk.rotate(h)
            self.assertEqual(sorted(gone), sorted(dry))
            left = sorted(p.name for p in h.iterdir() if bk.DATE_RE.match(p.name) and not p.is_symlink())
            self.assertEqual(len(left), 20 + 1)              # 14 + 6 + ungültiges Datum
            for n in ("notizen", "2025-01-01.txt", "2025-13-01", "2025-01-02"):
                self.assertTrue(os.path.lexists(h / n), n)
            self.assertTrue(other.exists())
            self.assertIn((start + dt.timedelta(99)).isoformat(), left)
            with self.assertRaises(SystemExit):
                bk.rotate(other)                             # außerhalb ROOT: Abbruch
        finally:
            bk.ROOT = old


class Staging(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.src = self.t / "src"
        (self.src / "cache").mkdir(parents=True)
        (self.src / "sub").mkdir()
        (self.src / "a.txt").write_text("hallo")
        (self.src / "bot.lock").write_text("")
        (self.src / "cache" / "gross.md").write_text("x" * 1000)
        (self.src / "sub" / "b.json").write_text("{}")
        os.symlink("a.txt", self.src / "link")
        # WAL-DB mit offenem Schreiber, Daten nur im -wal (nicht checkpointed)
        self.db = sqlite3.connect(self.src / "app.db")
        self.db.execute("pragma journal_mode=wal")
        self.db.execute("pragma wal_autocheckpoint=0")
        self.db.execute("create table t(x)")
        self.db.executemany("insert into t values (?)", [(i,) for i in range(500)])
        self.db.commit()
        self.assertTrue((self.src / "app.db-wal").exists())
        self.sd = self.t / "staging"
        self.items = [dict(kind="dir", src=self.src, dst="home/src", exclude=["/cache", "*.lock"]),
                      dict(kind="file", src=self.src / "a.txt", dst="home/single.txt"),
                      dict(kind="cmd", cmd=["echo", "cron"], dst="crontab.txt"),
                      dict(kind="dir", src=self.t / "gibtsnicht", dst="home/opt", optional=True)]

    def tearDown(self):
        self.db.close()

    def test_stage_konsistent_und_gefiltert(self):
        st = bk.stage("test", self.sd, self.items)
        self.assertTrue(st["ok"], st["errors"])
        s = self.sd / "home/src"
        self.assertEqual((s / "a.txt").read_text(), "hallo")
        self.assertFalse((s / "cache").exists())
        self.assertFalse((s / "bot.lock").exists())
        self.assertFalse((s / "app.db-wal").exists())
        self.assertFalse((s / "app.db-shm").exists())
        self.assertTrue(os.path.islink(s / "link"))
        c = sqlite3.connect(f"file:{s / 'app.db'}?mode=ro&immutable=1", uri=True)
        self.assertEqual(c.execute("select count(*) from t").fetchone()[0], 500)   # WAL-Inhalt dabei
        c.close()
        self.assertEqual(st["sqlite"], {"home/src/app.db": "ok"})
        self.assertEqual((self.sd / "crontab.txt").read_text(), "cron\n")
        self.assertEqual(oct(self.sd.stat().st_mode & 0o777), "0o700")
        self.assertFalse(list(self.sd.rglob("*.bk-tmp")))
        errs, n, nsql = bk.verify(self.sd)
        self.assertEqual((errs, nsql), ([], 1))
        self.assertEqual(n, st["files"])

    def test_zweiter_lauf_behaelt_inodes_und_spiegelt(self):
        bk.stage("test", self.sd, self.items)
        s = self.sd / "home/src"
        ino_db, ino_a = (s / "app.db").stat().st_ino, (s / "a.txt").stat().st_ino
        (self.src / "sub" / "b.json").unlink()
        (self.sd / "fremd.txt").write_text("alt")            # Altlast im Staging-Root
        st = bk.stage("test", self.sd, self.items)
        self.assertTrue(st["ok"], st["errors"])
        self.assertEqual((s / "app.db").stat().st_ino, ino_db)   # unverändert -> gleiche Datei (Hardlink-fähig)
        self.assertEqual((s / "a.txt").stat().st_ino, ino_a)
        self.assertFalse((s / "sub" / "b.json").exists())
        self.assertFalse((self.sd / "fremd.txt").exists())
        self.db.execute("insert into t values (1)")
        self.db.commit()
        bk.stage("test", self.sd, self.items)
        self.assertNotEqual((s / "app.db").stat().st_ino, ino_db)

    def test_include_nur_public(self):
        ssh = self.t / "ssh"
        ssh.mkdir()
        for n in ("id_x", "id_x.pub", "authorized_keys", "known_hosts"):
            (ssh / n).write_text(n)
        bk.stage("test", self.sd, [dict(kind="dir", src=ssh, dst="home/.ssh", include=bk.SSH_PUBLIC)])
        self.assertEqual(sorted(p.name for p in (self.sd / "home/.ssh").iterdir()),
                         ["authorized_keys", "id_x.pub", "known_hosts"])

    def test_fehler_und_fallback(self):
        calls = []

        def fake_docker(container, cpath, dst):
            calls.append((container, cpath))
            c = sqlite3.connect(dst)
            c.execute("create table y(z)")
            c.commit()
            c.close()

        orig_copy, orig_docker = bk.sqlite_copy, bk.docker_sqlite_copy
        bk.sqlite_copy = lambda s, d: (_ for _ in ()).throw(sqlite3.OperationalError("readonly"))
        bk.docker_sqlite_copy = fake_docker
        try:
            items = [dict(kind="dir", src=self.src, dst="home/src", exclude=["/cache"],
                          sqlite_fallback={"app.db": ("cont", "/data/app.db")}),
                     dict(kind="file", src=self.t / "fehlt", dst="x")]
            st = bk.stage("test", self.sd, items)
        finally:
            bk.sqlite_copy, bk.docker_sqlite_copy = orig_copy, orig_docker
        self.assertEqual(calls, [("cont", "/data/app.db")])
        self.assertEqual(st["sqlite"]["home/src/app.db"], "ok")
        self.assertFalse(st["ok"])
        self.assertEqual(len(st["errors"]), 1)
        self.assertIn("x:", st["errors"][0])

    def test_verify_findet_fehler(self):
        bk.stage("test", self.sd, self.items)
        (self.sd / "home/src/a.txt").write_text("laenger als vorher")
        (self.sd / "home/single.txt").unlink()
        (self.sd / "home/src/app.db").write_bytes(bk.SQLITE_MAGIC + b"\x00" * 200)
        errs, _, _ = bk.verify(self.sd)
        self.assertTrue(any("fehlt: home/single.txt" in e for e in errs))
        self.assertTrue(any("Größe: home/src/a.txt" in e for e in errs))
        self.assertTrue(any("app.db" in e for e in errs))

    def test_immutable_bei_wal_ohne_walfile(self):
        # alte WAL-Kopie ohne -wal daneben: Quelle darf keine -shm/-wal bekommen
        self.db.execute("pragma wal_checkpoint(truncate)")
        p = self.t / "alt.db"
        c = sqlite3.connect(p)
        c.execute("pragma journal_mode=wal")
        c.execute("create table q(a)")
        c.commit()
        c.close()
        self.assertFalse(Path(str(p) + "-wal").exists())
        bk.sqlite_copy(p, self.t / "kopie.db")
        self.assertFalse(Path(str(p) + "-wal").exists())
        self.assertFalse(Path(str(p) + "-shm").exists())
        self.assertEqual(bk.integrity(self.t / "kopie.db"), "ok")


class Status(unittest.TestCase):
    def test_status(self):
        r = Path(tempfile.mkdtemp())
        self.assertEqual(bk.status(r), "Backup: noch kein Stand")
        (r / ".last.json").write_text(json.dumps(dict(time="2026-11-26 03:31", size="45M", ok=True, epoch=time.time())))
        self.assertEqual(bk.status(r), "Backup: letzter Stand 2026-11-26 03:31, Größe 45M, OK")
        (r / ".last.json").write_text(json.dumps(dict(time="x", size="1M", ok=False, errors=["pi-services nicht erreichbar"],
                                                      epoch=time.time())))
        self.assertIn("FEHLER: pi-services nicht erreichbar", bk.status(r))
        (r / ".last.json").write_text(json.dumps(dict(time="x", size="1M", ok=True, epoch=time.time() - 30 * 3600)))
        self.assertIn("FEHLER: letzter Lauf vor 30 h", bk.status(r))

    def test_summary(self):
        r = Path(tempfile.mkdtemp())
        for n in ("2026-11-25", "2026-11-26", ".incomplete-2026-11-27"):
            (r / "pi-base" / n).mkdir(parents=True)
        s = bk.summary(r)
        self.assertTrue(s.startswith("💾 Backup: pi-base 2 Stände, pi-services 0 Stände · "), s)


if __name__ == "__main__":
    unittest.main()
