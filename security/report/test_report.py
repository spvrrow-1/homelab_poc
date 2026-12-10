# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
import json, os, sqlite3, tempfile, time, unittest
from pathlib import Path

import scan
import report as R
import ai
from test_scan import APT, SS, AUTH, trivy_report

NOW = time.time()


def cons_pi_base():
    return [{"name": "uptime-kuma", "image": "louislam/uptime-kuma:2", "net": "pi-base_default", "user": "root",
             "ports": [{"host_ip": "0.0.0.0", "host_port": "3001", "c": "3001/tcp"}],
             "compose_file": "/home/pi/pi-base/docker-compose.yml", "compose_service": "uptime-kuma",
             "compose_project": "pi-base", "privileged": False, "docker_sock": False, "pid_host": False},
            {"name": "adguard", "image": "adguard/adguardhome:latest", "net": "host", "user": "root", "ports": [],
             "compose_file": "/home/pi/pi-base/docker-compose.yml", "compose_service": "adguard",
             "compose_project": "pi-base", "privileged": False, "docker_sock": False, "pid_host": False},
            {"name": "app", "image": "example/app:2.49.6", "net": "app_default", "user": "1000:1000", "ports": [],
             "compose_file": "/home/pi/app/docker-compose.yml", "compose_service": "app",
             "compose_project": "app", "privileged": False, "docker_sock": False, "pid_host": False}]


def host(name="pi-base", **over):
    t = {"start": int(NOW) - 3600, "dauer_s": 600, "temp_max": 71.2, "fehler": [],
         "images": {"example/app:2.49.6": scan.summarize_trivy(trivy_report()),
                    "louislam/uptime-kuma:2": {"critical": 0, "high": 2, "fixbar": 2, "critical_fixbar": 0, "top": []}},
         "repo": None}
    d = {"host": name, "temp": 51.0, "apt": dict(scan.parse_apt(APT), lists_age_days=1.0),
         "neustart": {"uptime_days": 3.2, "required": False, "kernel_newer": None},
         "ports": scan.parse_ss(SS), "ssh": scan.parse_sshd([("x", "")]), "ssh_log": dict(scan.parse_auth(AUTH[:3]), lesbar=True),
         "docker": {"containers": cons_pi_base()}, "rechte": [], "tailscale": {"ip": "100.64.0.10", "funnel": False},
         "trivy": t}
    d.update(over)
    return d


class EvaluateTest(unittest.TestCase):
    def test_findings_and_order(self):
        f = R.evaluate({"pi-base": host()}, NOW)
        kinds = [x["kind"] for x in f]
        sevs = [x["sev"] for x in f]
        self.assertEqual(sevs, sorted(sevs, key=R.SEV_ORDER.get))
        self.assertIn("apt", kinds)
        self.assertIn("ssh-pass", kinds)
        ap = next(x for x in f if x["kind"] == "apt")
        self.assertEqual(ap["sev"], "mittel")
        self.assertIn("2 Sicherheitsupdates", ap["text"])
        self.assertEqual(ap["fix"], "sudo apt update && sudo apt full-upgrade")
        port = [x for x in f if x["kind"] == "port-lan"]
        self.assertTrue(any("4444" in x["text"] and x["sev"] == "mittel" for x in port))
        self.assertTrue(any("3001 uptime-kuma" in x["text"] and x["sev"] == "niedrig" for x in port))
        self.assertEqual(R.ampel(f), "🟡")

    def test_ssh_pass_hint_keys_only(self):
        f = R.evaluate({"pi-base": host()}, NOW)
        s = next(x for x in f if x["kind"] == "ssh-pass")
        self.assertIn("nur per Schlüssel", s["text"])
        h = host(ssh_log={"lesbar": True, "fehl": 0, "ok": {"password": 2}, "fehl_quellen": {}})
        s = next(x for x in R.evaluate({"pi-base": h}, NOW) if x["kind"] == "ssh-pass")
        self.assertIn("2× mit Passwort", s["text"])

    def test_public_ssh_failures_red(self):
        h = host(ssh_log=dict(scan.parse_auth(["Failed password for root from 185.220.101.1 port 1 ssh2"]), lesbar=True))
        f = R.evaluate({"pi-base": h}, NOW)
        self.assertEqual(f[0]["kind"], "ssh-fail")
        self.assertEqual(R.ampel(f), "🔴")

    def test_journal_unreadable_gives_setup_command(self):
        f = R.evaluate({"pi-base": host(ssh_log={"lesbar": False})}, NOW)
        j = next(x for x in f if x["kind"] == "journal")
        self.assertEqual(j["fix"], "sudo bash ~/homelab/ops/tools/secreport-setup.sh")

    def test_image_findings_and_fixes(self):
        f = R.evaluate({"pi-base": host()}, NOW)
        app = next(x for x in f if "app:2.49.6" in x["text"])
        self.assertEqual(app["sev"], "mittel")
        self.assertIn("CVE-2026-0001", app["text"])
        self.assertIsNone(app["fix"])                       # Version gepinnt -> kein pull-Befehl
        self.assertIn("fest eingetragen", app["text"])
        kuma = next(x for x in f if "uptime-kuma:2" in x["text"])
        self.assertEqual(kuma["fix"], "docker compose -f ~/pi-base/docker-compose.yml pull uptime-kuma && "
                                      "docker compose -f ~/pi-base/docker-compose.yml up -d uptime-kuma")

    def test_image_fix_selfbuilt(self):
        c = [{"image": "myapp-myapp", "compose_file": "/home/pi/myapp/docker-compose.yml",
              "compose_service": "myapp", "compose_project": "myapp"}]
        fix, note = R.image_fix("myapp-myapp", c)
        self.assertEqual(fix, "cd ~/myapp && docker compose build --pull myapp && docker compose up -d myapp")
        self.assertEqual(R.image_fix("x:1", [])[0], None)

    def test_docker_risks_and_perms(self):
        cons = cons_pi_base()
        cons[0] = dict(cons[0], docker_sock=True, privileged=True)
        h = host(docker={"containers": cons}, rechte=[{"pfad": "~/myapp/.env", "modus": "0o644", "welt_schreibbar": False}])
        f = R.evaluate({"pi-base": h}, NOW)
        kinds = {x["kind"]: x for x in f}
        self.assertEqual(kinds["docker-sock"]["sev"], "hoch")
        self.assertEqual(kinds["privileged"]["sev"], "hoch")
        self.assertEqual(kinds["perms"]["fix"], "chmod 600 ~/myapp/.env")
        self.assertIn("adguard", kinds["hostnet"]["text"])

    def test_lab_containers_not_rated_but_privileged_is(self):
        lab = {"name": "lab-box", "image": "lab-box:local", "net": "lab_ssh", "user": "root", "ports": [],
               "compose_file": "/home/pi/homelab/lab/docker-compose.yml", "compose_service": "box",
               "compose_project": "lab", "privileged": True, "docker_sock": False, "pid_host": False}
        t = dict(host()["trivy"], lab_uebersprungen=["lab-box"])
        h = host(docker={"containers": cons_pi_base() + [lab]}, trivy=t)
        f = R.evaluate({"pi-base": h}, NOW)
        self.assertTrue(any(x["kind"] == "privileged" and "lab-box" in x["text"] for x in f))
        self.assertFalse(any(x["kind"] == "root-container" and "lab-box" in x["text"] for x in f))
        self.assertIn("Lab (absichtlich verwundbar, nicht gescannt): lab-box", "\n".join(R.host_lines("pi-base", h)))

    def test_repo_secret_is_red_without_content(self):
        t = dict(host()["trivy"], repo=scan.summarize_trivy(trivy_report()))
        f = R.evaluate({"pi-base": host(trivy=t)}, NOW)
        s = next(x for x in f if x["kind"] == "secret")
        self.assertEqual(s["sev"], "hoch")
        self.assertIn("app/config.py:3", s["text"])
        self.assertNotIn("ghp_", json.dumps(f))
        self.assertTrue(any(x["kind"] == "dockerfile" for x in f))

    def test_offline_and_stale_and_missing_scan(self):
        f = R.evaluate({"pi-services": {"host": "pi-services", "error": "nicht erreichbar"}}, NOW)
        self.assertEqual(f[0]["kind"], "offline")
        old = dict(host()["trivy"], start=int(NOW - 10 * 86400))
        self.assertTrue(any(x["kind"] == "trivy-alt" for x in R.evaluate({"p": host(trivy=old)}, NOW)))
        self.assertTrue(any("noch kein Trivy" in x["text"] for x in R.evaluate({"p": host(trivy=None)}, NOW)))

    def test_reboot_and_funnel(self):
        h = host(neustart={"uptime_days": 40, "required": True, "kernel_newer": "6.12.47+rpt-rpi-v8"},
                 tailscale={"ip": "100.1.1.1", "funnel": True})
        f = R.evaluate({"p": h}, NOW)
        self.assertEqual(f[0]["kind"], "funnel")
        self.assertTrue(any(x["kind"] == "reboot" and x["fix"] == "sudo reboot" for x in f))

    def test_green_when_clean(self):
        h = host(apt={"total": 0, "security": [], "lists_age_days": 1}, ports=[],
                 ssh=scan.parse_sshd([("x", "PasswordAuthentication no")]),
                 docker={"containers": []}, trivy=dict(host()["trivy"], images={}))
        self.assertEqual(R.ampel(R.evaluate({"p": h}, NOW)), "🟢")


class FormatTest(unittest.TestCase):
    def test_tg_html_escapes_and_codes(self):
        self.assertEqual(R.tg_html("a < b & `cmd > x`"), "a &lt; b &amp; <code>cmd &gt; x</code>")

    def test_plain_summary_top3_and_lesson(self):
        f = R.evaluate({"pi-base": host()}, NOW)
        s = R.plain_summary(f, week=0)
        self.assertTrue(s.startswith("🟡 Gesamtlage:"))
        self.assertIn("Top-3:\n1. ", s)
        self.assertIn("`sudo apt update && sudo apt full-upgrade`", s)
        self.assertIn("📚 Lern-Happen:", s)
        self.assertIn("TryHackMe:", s)
        self.assertNotIn("4.", s.split("📚")[0])

    def test_lesson_rotates_without_findings(self):
        a = R.lesson([], week=0)[0]
        b = R.lesson([], week=1)[0]
        self.assertNotEqual(a, b)
        self.assertTrue(all(k in R.LESSONS for k in R.ROTATE))

    def test_host_lines(self):
        lines = R.host_lines("pi-base", host())
        self.assertTrue(lines[0].startswith("🖥 pi-base · up 3.2 d"))
        self.assertIn("Updates 3 (2 Sicherheit)", lines[1])
        self.assertIn("SSH: Passwort an · Fehlversuche 7 d: 1", lines[2])
        self.assertIn("LAN: 22 SSH, 3001 uptime-kuma", lines[3])
        self.assertIn("TS: 53 DNS, 5900 VNC", lines[3])
        self.assertIn("app 1K/2H", lines[4])
        self.assertEqual(R.host_lines("pi-services", {"error": "x"}), ["🏠 pi-services ⚠️ keine Daten"])

    def test_build_report_without_ai(self):
        rep = R.build_report(use_ai=False, hosts={"pi-base": host(), "pi-services": {"error": "nicht erreichbar"}})
        self.assertTrue(rep["plain"].startswith("🛡 Sicherheitsbericht"))
        self.assertIn("🏠 pi-services ⚠️ keine Daten", rep["plain"])
        self.assertIn("<code>", rep["text"])
        self.assertLessEqual(len(rep["plain"]), 3600)
        self.assertEqual(rep["ai_info"], "aus")
        json.dumps(rep["raw"])

    def test_build_report_with_ai(self):
        conn = sqlite3.connect(":memory:")
        def fake(prompt, key, model):
            self.assertIn('"ampel":"🟡"', prompt)
            return {"content": [{"type": "text", "text": "🟡 Gesamtlage: ok.\nTop-3:\n1. Updates – `sudo apt update && sudo apt full-upgrade`"}],
                    "usage": {"input_tokens": 5000, "output_tokens": 400}}
        orig = ai.request
        ai.request = fake
        try:
            rep = R.build_report(hosts={"pi-base": host()}, key="k", conn=conn)
        finally:
            ai.request = orig
        self.assertIn("🤖 🟡 Gesamtlage: ok.", rep["plain"])
        self.assertIn("🖥 pi-base", rep["plain"])          # Fakten bleiben


class SendTest(unittest.TestCase):
    def test_deliver_message_doc_and_msglog(self):
        import hl, tgcmd
        d = Path(tempfile.mkdtemp())
        (d / "bot-admin.env").write_text("TOKEN=123:abc\n")
        old_conf, old_state = hl.CONF, tgcmd.STATE
        hl.CONF, tgcmd.STATE = d, d / "state"
        calls = []
        def api(tok, method, **p):
            calls.append((tok, method, p)); return {"ok": True, "result": {"message_id": 7}}
        def doc(tok, to, name, data, caption=""):
            calls.append((tok, "doc", name)); json.loads(data); return {"result": {"message_id": 8}}
        try:
            rep = R.build_report(use_ai=False, hosts={"pi-base": host()})
            mids = R.deliver(rep, {"chat_id": "-100", "message_thread_id": 9}, api=api, doc=doc)
            self.assertEqual(mids, [7, 8])
            self.assertEqual(calls[0][1], "sendMessage")
            self.assertEqual(calls[0][2]["parse_mode"], "HTML")
            self.assertEqual(calls[0][2]["message_thread_id"], 9)
            self.assertTrue(calls[1][2].startswith("sicherheit-"))
            self.assertEqual(sorted(tgcmd.MsgLog("admin").ids("-100", "bot")), [7, 8])
            # eigener Security-Bot hat Vorrang
            (d / "bot-security.env").write_text("TOKEN=999:sec\n")
            self.assertEqual(R.token(), ("999:sec", "security"))
        finally:
            hl.CONF, tgcmd.STATE = old_conf, old_state

    def test_multipart(self):
        body, ctype = R.multipart({"chat_id": "1"}, {"document": ("a.json", b"{}", "application/json")})
        b = ctype.split("boundary=")[1]
        self.assertIn(f"--{b}\r\n".encode(), body)
        self.assertIn(b'filename="a.json"', body)
        self.assertTrue(body.endswith(f"--{b}--\r\n".encode()))


class SentinelTest(unittest.TestCase):
    def test_counts_last_week_or_none(self):
        p = Path(tempfile.mkdtemp()) / "s.db"
        self.assertIsNone(R.sentinel_alarms(p))
        c = sqlite3.connect(p)
        c.execute("create table alerts(ts int, text text)")
        c.executemany("insert into alerts values(?, 'x')", [(int(NOW),), (int(NOW - 86400),), (int(NOW - 30 * 86400),)])
        c.commit(); c.close()
        self.assertEqual(R.sentinel_alarms(p), 2)
        q = Path(tempfile.mkdtemp()) / "anders.db"
        sqlite3.connect(q).execute("create table x(a)").connection.commit()
        self.assertIsNone(R.sentinel_alarms(q))


if __name__ == "__main__":
    unittest.main()
