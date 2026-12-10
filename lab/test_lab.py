# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Tests fürs Übungs-Lab (labctl.py) und die Anbindung im Admin-Bot.
python3 -m unittest discover -s lab   bzw.   python3 ops/tools/minitest.py lab/test_lab.py"""
import json, sys, tempfile, unittest
from pathlib import Path
from unittest import mock

H = Path(__file__).resolve().parent
import os
os.environ["PI_BASE_TS_IP"] = "100.64.0.10"   # synthetische Tailscale-IP für die Tests
sys.path.insert(0, str(H)); sys.path.insert(0, str(H.parent / "lib")); sys.path.insert(0, str(H.parent / "ops" / "admin"))
import labctl as lab  # noqa: E402

ALL = list(lab.CONTAINERS)


def challenges(*rows):
    return json.dumps({"status": "success", "data": [
        {"name": f"c{i}", "difficulty": d, "solved": s, "disabledEnv": e} for i, (d, s, e) in enumerate(rows)]})


class FakeDocker:
    """Ersetzt lab.sh: merkt Aufrufe, liefert laufende Container und Juice-Shop-Antworten."""

    def __init__(self, up=(), juice=None, code="AbC123"):
        self.up, self.calls, self.code = list(up), [], code
        self.juice = juice or challenges((1, True, None), (2, False, None))

    def __call__(self, cmd, timeout=60):
        self.calls.append(cmd)
        if cmd[:2] == ["docker", "ps"]:
            return 0, "\n".join(self.up)
        if cmd[:2] == ["docker", "exec"]:
            url = cmd[-1]
            if url.endswith("/api/Challenges"):
                return 0, self.juice
            if url.endswith("/rest/continue-code"):
                return 0, json.dumps({"continueCode": self.code})
            return 0, "{}"
        if cmd[:2] == ["docker", "stats"]:
            return 0, "\n".join(f"{n} 100MiB / 640MiB" for n in self.up)
        if cmd[:2] == ["bash", str(lab.H / "dc.sh")]:
            if cmd[2] == "stop":
                self.up = []
            if cmd[2] == "up":
                self.up = ALL[:]
            return 0, "ok"
        if cmd[:2] == ["ip", "-4"]:
            return 0, f"inet {lab.BIND}/32 scope global tailscale0"
        return 0, ""

    def did(self, *prefix):
        return any(c[:len(prefix)] == list(prefix) for c in self.calls)


class Base(unittest.TestCase):
    def setUp(self):
        d = Path(tempfile.mkdtemp())
        for name, val in (("DATA", d), ("STAMP", d / "started"), ("CODE_FILE", d / "code")):
            p = mock.patch.object(lab, name, val); p.start(); self.addCleanup(p.stop)
        self.notes = []
        p = mock.patch.object(lab, "notify", self.notes.append); p.start(); self.addCleanup(p.stop)

    def docker(self, **kw):
        f = FakeDocker(**kw)
        p = mock.patch.object(lab, "sh", f); p.start(); self.addCleanup(p.stop)
        return f


class TestProgress(Base):
    def test_counts_per_difficulty(self):
        p = lab.parse_progress(challenges((1, True, None), (1, False, None), (3, True, None), (6, False, None)))
        self.assertEqual((p["solved"], p["total"]), (2, 4))
        self.assertEqual(p["by"], {1: [1, 2], 3: [1, 1], 6: [0, 1]})

    def test_docker_disabled_not_counted(self):
        p = lab.parse_progress(challenges((1, True, None), (2, False, "Docker"), (2, False, "Windows")))
        self.assertEqual((p["solved"], p["total"]), (1, 2))

    def test_bad_input(self):
        for raw in ("", "<html>", "{}", json.dumps({"data": []}), json.dumps({"data": "x"}), None):
            self.assertIsNone(lab.parse_progress(raw))

    def test_format(self):
        t = lab.fmt_progress(lab.parse_progress(challenges((1, True, None), (2, False, None))))
        self.assertIn("1/2 gelöst (50 %)", t)
        self.assertIn("1★ 1/1 · 2★ 0/1", t)
        self.assertIn("nicht lesbar", lab.fmt_progress(None))


class TestAutostop(Base):
    def test_due(self):
        self.assertFalse(lab.due(None, 10 ** 9))
        self.assertFalse(lab.due(1000, 1000 + lab.LIMIT - 1))
        self.assertTrue(lab.due(1000, 1000 + lab.LIMIT))

    def test_stops_after_3h_and_notifies(self):
        f = self.docker(up=ALL)
        lab.set_started(1000)
        out = lab.autostop(now=lambda: 1000 + 3 * 3600 + 60)
        self.assertIn("automatisch gestoppt", out)
        self.assertTrue(f.did("bash", str(lab.H / "dc.sh"), "stop"))
        self.assertEqual(self.notes, [out])
        self.assertFalse(lab.STAMP.exists())
        self.assertEqual(lab.CODE_FILE.read_text().strip(), "AbC123")   # Fortschritt vor dem Stopp gesichert

    def test_keeps_running_before_limit(self):
        f = self.docker(up=ALL)
        lab.set_started(1000)
        self.assertEqual(lab.autostop(now=lambda: 1000 + 2 * 3600), "")
        self.assertFalse(f.did("bash", str(lab.H / "dc.sh"), "stop"))
        self.assertEqual(self.notes, [])

    def test_manual_start_gets_stamp(self):
        self.docker(up=ALL)
        self.assertEqual(lab.autostop(now=lambda: 5000), "Startzeit gesetzt")
        self.assertEqual(lab.started_at(), 5000)

    def test_not_running_clears_stamp(self):
        f = self.docker(up=[])
        lab.set_started(1000)
        self.assertEqual(lab.autostop(now=lambda: 10 ** 9), "")
        self.assertFalse(lab.STAMP.exists())
        self.assertFalse(f.did("bash", str(lab.H / "dc.sh"), "stop"))

    def test_code_not_overwritten_when_nothing_solved(self):
        self.docker(up=ALL, juice=challenges((1, False, None)), code="NEU")
        lab.CODE_FILE.write_text("ALT\n")
        self.assertFalse(lab.save_code())
        self.assertEqual(lab.CODE_FILE.read_text().strip(), "ALT")

    def test_start_sets_timer_and_restores(self):
        f = self.docker(up=[])
        lab.CODE_FILE.write_text("XyZ9\n")
        with mock.patch.object(lab, "wait_juice", lambda: True):
            out = lab.start(now=lambda: 777)
        self.assertIn("Lab läuft", out)
        self.assertIn("wiederhergestellt", out)
        self.assertEqual(lab.started_at(), 777)
        self.assertTrue(any(c[-1].endswith("/rest/continue-code/apply/XyZ9") and "PUT" in c for c in f.calls))

    def test_start_when_running_only_resets_timer(self):
        f = self.docker(up=ALL)
        self.assertIn("bereits", lab.start(now=lambda: 42))
        self.assertEqual(lab.started_at(), 42)
        self.assertFalse(f.did("bash", str(lab.H / "dc.sh"), "up", "-d", "--no-build"))

    def test_bad_code_not_applied(self):
        f = self.docker(up=ALL)
        lab.CODE_FILE.write_text("x; rm -rf /\n")
        self.assertFalse(lab.restore_code())
        self.assertFalse(any("apply" in c[-1] for c in f.calls if c[:2] == ["docker", "exec"]))


class TestMenu(Base):
    def test_menu_buttons(self):
        self.docker(up=[])
        text, kb = lab.menu()
        self.assertIn("aus", text)
        btn = {b["text"]: b["callback_data"] for row in kb["inline_keyboard"] for b in row}
        self.assertEqual(btn, {"▶️ Start": "lab|start", "⏹ Stopp": "lab|stop",
                               "📊 Stand": "lab|stand", "🔑 Zugang": "lab|zugang"})

    def test_stand_and_zugang(self):
        self.docker(up=ALL)
        lab.set_started(0)
        with mock.patch.object(lab.time, "time", lambda: 3600):
            text, _ = lab.callback("lab|stand", None)
        self.assertIn("Auto-Stopp in 2 h 00 min", text)
        self.assertIn("1/2 gelöst", text)
        text, _ = lab.callback("lab|zugang", None)
        self.assertIn("ssh -p 2222 root@100.64.0.10", text)
        self.assertIn("ops/tools/lab-addkey.sh", text)

    def test_start_runs_in_background_and_shows_result(self):
        self.docker(up=[])
        jobs, shown = [], []
        with mock.patch.object(lab, "wait_juice", lambda: True):
            text, kb = lab.callback("lab|start", lambda t, k: shown.append(t), runner=jobs.append)
            self.assertIn("startet", text)
            self.assertEqual(shown, [])
            busy, _ = lab.callback("lab|stop", lambda t, k: None, runner=jobs.append)
            self.assertIn("läuft schon", busy)       # nur ein Start/Stopp gleichzeitig
            jobs[0]()
        self.assertEqual(len(jobs), 1)
        self.assertIn("Lab läuft", shown[0])
        text, _ = lab.callback("lab|stop", lambda t, k: shown.append(t), runner=lambda fn: fn())
        self.assertIn("stoppt", text)
        self.assertIn("gestoppt", shown[-1])


class TestAdminBot(Base):
    @classmethod
    def setUpClass(cls):
        import adminbot
        cls.ab = adminbot

    def test_command_unique_and_in_help(self):
        self.assertEqual(self.ab.CMDS.resolve("/lb"), "/lab")
        self.assertIn("/lab (/lb)", self.ab.HELP)
        self.assertIn("security", self.ab.TOPIC_LABEL)
        self.assertIn("security", self.ab.TOPIC_BOTS)

    def _msg(self, text, chat="111", tid=None):
        m = {"message_id": 1, "text": text, "from": {"id": 111}, "chat": {"id": int(chat), "type": "private"}}
        if tid:
            m.update(message_thread_id=tid, is_topic_message=True, chat={"id": -100, "type": "supergroup"})
        return m

    def test_lab_command_returns_menu(self):
        self.docker(up=[])
        with mock.patch.object(self.ab.hl, "owner_id", lambda: "111"), \
                mock.patch.object(self.ab.hl, "group_id", lambda: "-100"), \
                mock.patch.object(self.ab, "msglog", lambda: mock.Mock()):
            text, kb = self.ab.on_message(self._msg("/lb"), "adminbot")
            self.assertIn("Übungs-Lab", text)
            topics = {"system": ("-100", 5), "security": ("-100", 9)}
            with mock.patch.object(self.ab.hl, "topic", lambda n: topics.get(n, (None, None))):
                text, _ = self.ab.on_message(self._msg("/lab", tid=9), "adminbot")
                self.assertIn("Übungs-Lab", text)
                self.assertIsNone(self.ab.on_message(self._msg("/status", tid=9), "adminbot"))

    def test_callback_routed_to_lab(self):
        self.docker(up=[])
        shown = []
        with mock.patch.object(self.ab, "call", lambda *a, **k: {}), \
                mock.patch.object(self.ab, "show", lambda m, t, k: shown.append(t)):
            self.ab.on_callback({"id": "q", "data": "lab|zugang", "message": {"chat": {"id": 1}, "message_id": 2}})
        self.assertIn("ssh -p 2222", shown[0])


class TestAddKey(unittest.TestCase):
    """ops/tools/lab-addkey.sh mit Attrappen für docker/dc.sh (Volume = Temp-Ordner)."""
    def run_add(self, key, *args):
        import os, subprocess
        d = Path(tempfile.mkdtemp())
        (d / "bin").mkdir(); (d / "srv").mkdir()
        (d / "bin" / "docker").write_text("#!/bin/sh\nexit 0\n"); (d / "bin" / "docker").chmod(0o755)
        # dc.sh-Attrappe: führt das sh -c-Skript lokal aus, /srv/ssh -> Temp-Ordner
        (d / "dc.sh").write_text('for a; do last="$a"; done; printf %s "$last" | sed "s#/srv/ssh#' + str(d / "srv") + '#g" | sh\n')
        env = dict(os.environ, PATH=f"{d / 'bin'}:{os.environ['PATH']}", LAB_DC=str(d / "dc.sh"))
        p = subprocess.run(["bash", str(H.parent / "ops/tools/lab-addkey.sh"), *args], input=key + "\n",
                           capture_output=True, text=True, env=env)
        ak = d / "srv" / "authorized_keys"
        return p.returncode, p.stdout + p.stderr, (ak.read_text() if ak.exists() else "")

    KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDKta+hLJvoHCn4IZ3DhWQ92QIzlMF+SeeV52dKHhjpg test-key"

    def test_valid_key_added_once(self):
        import shutil
        if not shutil.which("ssh-keygen"):
            self.skipTest("ssh-keygen fehlt")
        rc, out, ak = self.run_add(self.KEY)
        self.assertEqual(rc, 0, out)
        self.assertIn("eingetragen", out)
        self.assertIn("Nächste Schritte", out)
        self.assertEqual(ak.strip(), self.KEY)

    def test_rejects_private_and_options_and_garbage(self):
        for bad in ("-----BEGIN OPENSSH PRIVATE KEY-----", 'command="sh" ' + self.KEY, "hallo", "ssh-ed25519 AAAA$(id)"):
            rc, out, ak = self.run_add(bad)
            self.assertNotEqual(rc, 0, bad)
            self.assertEqual(ak, "")


if __name__ == "__main__":
    unittest.main()
