# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
import datetime as dt, json, sys, tempfile, time, unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent / "lib"))
import hl  # noqa: E402
import radar  # noqa: E402

NOW = time.mktime((2026, 11, 26, 12, 0, 0, 0, 0, -1))
TODAY = dt.date(2026, 11, 26)

KEV = json.dumps({"vulnerabilities": [
    {"cveID": "CVE-2026-1001", "vendorProject": "OpenBSD", "product": "OpenSSH", "vulnerabilityName": "OpenSSH Bug",
     "dateAdded": "2026-11-20", "shortDescription": "OpenSSH lets attackers in."},
    {"cveID": "CVE-2026-1002", "vendorProject": "Linux", "product": "Kernel", "vulnerabilityName": "Kernel Bug",
     "dateAdded": "2026-11-25", "shortDescription": "Linux kernel flaw."},
    {"cveID": "CVE-2020-0001", "vendorProject": "OpenBSD", "product": "OpenSSH", "vulnerabilityName": "alt",
     "dateAdded": "2021-01-01", "shortDescription": "alt"},
    {"cveID": "CVE-2026-1003", "vendorProject": "Microsoft", "product": "Windows Kernel", "vulnerabilityName": "x",
     "dateAdded": "2026-11-25", "shortDescription": "Windows"}]})

WID = """<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>
<item><title>[NEU] [hoch] Uptime Kuma: Mehrere Schwachstellen</title>
<link>https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4805</link>
<description>Ein Angreifer kann Uptime Kuma übernehmen.</description><category>hoch</category>
<pubDate>Thu, 26 Nov 2026 11:37:00 GMT</pubDate></item>
<item><title>[UPDATE] [hoch] OpenSSL: Mehrere Schwachstellen</title>
<link>https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-1</link>
<description>x</description><pubDate>Thu, 26 Nov 2026 10:37:00 GMT</pubDate></item>
<item><title>[NEU] [mittel] OpenSSL: Schwachstelle</title>
<link>https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-2</link>
<description>x</description><pubDate>Thu, 26 Nov 2026 10:37:00 GMT</pubDate></item>
<item><title>[NEU] [hoch] Linux Kernel: Mehrere Schwachstellen</title>
<link>https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-3</link>
<description>x</description><pubDate>Thu, 26 Nov 2026 10:37:00 GMT</pubDate></item>
<item><title>[NEU] [UNGEPATCHT] [kritisch] Vercel Next.js: Schwachstelle</title>
<link>https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4</link>
<description>x</description><pubDate>Thu, 26 Nov 2026 09:00:00 GMT</pubDate></item>
<item><title>[NEU] [hoch] Uralt: x</title><link>https://x?name=WID-SEC-2026-5</link>
<pubDate>Thu, 01 Oct 2026 09:00:00 GMT</pubDate></item>
</channel></rss>"""


def nvd_item(id_, desc, score=None, affected=None, status="Awaiting Analysis"):
    m = {"cvssMetricV31": [{"cvssData": {"baseScore": score}}]} if score is not None else {}
    return {"cve": {"id": id_, "vulnStatus": status, "descriptions": [{"lang": "en", "value": desc}],
                    "metrics": m, "affected": affected or []}}


NVD = json.dumps({"totalResults": 4, "vulnerabilities": [
    nvd_item("CVE-2026-2001", "Linux kernel: fix use after free", 7.8,
             [{"affectedData": [{"vendor": "Linux", "product": "Linux", "versions": []}]}]),
    nvd_item("CVE-2026-2002", "Uptime Kuma before 2.50.0 allows RCE", 9.4,
             [{"affectedData": [{"vendor": "louislam", "product": "uptime-kuma", "defaultStatus": "unaffected",
                                 "versions": [{"version": "0", "lessThan": "2.50.0", "status": "affected"}]}]}]),
    nvd_item("CVE-2026-2003", "Uptime Kuma before 2.40.0 allows XSS", 8.0,
             [{"affectedData": [{"vendor": "louislam", "product": "uptime-kuma", "defaultStatus": "unaffected",
                                 "versions": [{"version": "0", "lessThan": "2.40.0", "status": "affected"}]}]}]),
    nvd_item("CVE-2026-2004", "rejected", 9.0, status="Rejected"),
    nvd_item("CVE-2026-2005", "Some OpenSSH bug in a fork", 5.0)]})

GHSA = json.dumps([
    {"ghsa_id": "GHSA-aaaa", "cve_id": "CVE-2026-3001", "summary": "Next.js middleware bypass", "severity": "critical",
     "html_url": "https://github.com/advisories/GHSA-aaaa",
     "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "next"}, "vulnerable_version_range": ">= 15.0.0, < 15.5.9",
                          "first_patched_version": "15.5.9"}]},
    {"ghsa_id": "GHSA-bbbb", "cve_id": None, "summary": "aiohttp DoS", "severity": "high",
     "vulnerabilities": [{"package": {"ecosystem": "pip", "name": "aiohttp"}, "vulnerable_version_range": "< 3.13.3",
                          "first_patched_version": {"identifier": "3.13.3"}}]}])

HOST = {"pakete": {"dpkg": {"openssh-server": "1:9.2p1-2+deb12u7", "openssh-client": "1:9.2p1-2+deb12u7",
                            "openssl": "3.0.17-1~deb12u2", "tailscale": "1.90.1"}, "kernel": "6.12.47+rpt-rpi-v8"},
        "apt": {"security": [{"pkg": "openssh-server", "neu": "1:9.2p1-2+deb12u8"}], "other": ["openssh-client"]},
        "docker": {"containers": [
            {"image": "louislam/uptime-kuma:2.49.6", "compose_file": "/home/pi/pi-base/docker-compose.yml",
             "compose_service": "uptime-kuma", "compose_project": "pi-base"},
            {"image": "adguard/adguardhome:latest", "version": "v0.107.65", "compose_service": "adguard"},
            {"image": "bkimminich/juice-shop:v20.4.0", "compose_project": "lab"},
            {"image": "myapp-myapp", "compose_project": "myapp"}]},
        "trivy": {"images": {"louislam/uptime-kuma:2.49.6": {"os": "alpine 3.22.2"}}}}


def inventory(pip_version=None):
    items = radar.host_items("pi-base", HOST)
    items.append(radar.item("pi-services", "pip", "aiohttp", version=pip_version, eco="pip", pkg="aiohttp"))
    for i, it in enumerate(items):
        it["id"] = i
    return {"items": items, "fehler": []}


def all_advs():
    return (radar.parse_kev(KEV, TODAY) + radar.parse_wid(WID, NOW) + radar.parse_nvd(NVD)[0]
            + radar.parse_ghsa(GHSA))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self._old = (radar.DATA, radar.MODE_FILE, radar.INVENTORY, hl.CONF)
        radar.DATA, radar.MODE_FILE, radar.INVENTORY = self.tmp, self.tmp / "mode.json", self.tmp / "inventory.json"
        hl.CONF = self.tmp / "conf"
        self.c = radar.db(self.tmp / "radar.db")

    def tearDown(self):
        radar.DATA, radar.MODE_FILE, radar.INVENTORY, hl.CONF = self._old
        self.c.close()


class TestFeeds(unittest.TestCase):
    def test_kev_last_30_days(self):
        ids = [a["id"] for a in radar.parse_kev(KEV, TODAY)]
        self.assertEqual(ids, ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"])
        a = radar.parse_kev(KEV, TODAY)[0]
        self.assertTrue(a["kev"]) and self.assertEqual(a["products"], [("OpenBSD", "OpenSSH")])

    def test_wid_only_new_high(self):
        got = {a["id"]: a for a in radar.parse_wid(WID, NOW)}
        self.assertEqual(set(got), {"WID-SEC-2026-4805", "WID-SEC-2026-3", "WID-SEC-2026-4"})
        self.assertEqual(got["WID-SEC-2026-4805"]["products"], [("", "Uptime Kuma")])
        self.assertEqual(got["WID-SEC-2026-4"]["sev"], "kritisch")
        self.assertEqual(got["WID-SEC-2026-4"]["products"], [("", "Vercel Next.js")])

    def test_nvd(self):
        advs, total = radar.parse_nvd(NVD)
        self.assertEqual(total, 4)
        ids = [a["id"] for a in advs]
        self.assertNotIn("CVE-2026-2004", ids)
        kuma = next(a for a in advs if a["id"] == "CVE-2026-2002")
        self.assertEqual(kuma["cvss"], 9.4)
        self.assertIn(("louislam", "uptime-kuma"), kuma["products"])
        self.assertEqual(kuma["versions"]["uptimekuma"]["versions"][0]["lessThan"], "2.50.0")

    def test_ghsa(self):
        a, b = radar.parse_ghsa(GHSA)
        self.assertEqual(a["id"], "CVE-2026-3001")
        self.assertEqual(a["packages"], [("npm", "next", ">= 15.0.0, < 15.5.9", "15.5.9")])
        self.assertEqual(b["id"], "GHSA-bbbb")
        self.assertEqual(b["packages"][0][3], "3.13.3")

    def test_fetch_all_pagination_and_errors(self):
        calls, sleeps = [], []
        page = lambda i, total: json.dumps({"totalResults": total, "vulnerabilities": [
            nvd_item(f"CVE-2026-9{i}", "x", 9.0)]})

        def get(url, headers=None, timeout=90):
            calls.append(url)
            if url == radar.KEV_URL:
                return KEV
            if url == radar.WID_URL:
                raise RuntimeError("HTTP 503")
            if url.startswith(radar.NVD_URL):
                return page(len(calls), 3000)
            if url.startswith(radar.GHSA_URL):
                self.assertEqual(headers["Accept"], "application/vnd.github+json")
                self.assertIn("affects=", url)
                return GHSA
            raise AssertionError(url)
        advs, st = radar.fetch_all(inventory(), NOW, get=get, sleep=sleeps.append)
        self.assertFalse(st["BSI"]["ok"])
        self.assertIn("503", st["BSI"]["err"])
        self.assertTrue(st["KEV"]["ok"] and st["NVD"]["ok"] and st["GitHub"]["ok"])
        self.assertEqual(st["NVD"]["n"], 2)
        self.assertEqual(sleeps, [6])   # Rate-Limit ohne Key
        nvd_urls = [u for u in calls if u.startswith(radar.NVD_URL)]
        self.assertIn("pubStartDate=2026-11-25T", nvd_urls[0])
        self.assertIn("startIndex=2000", nvd_urls[1])
        self.assertEqual(len([u for u in calls if u.startswith(radar.GHSA_URL)]), 1)   # nur pip im Inventar


class TestInventory(unittest.TestCase):
    def test_host_items(self):
        items = {(i["kind"], i.get("pkg") or i["name"]): i for i in radar.host_items("pi-base", HOST)}
        ssh = items[("apt", "openssh-server")]
        self.assertEqual((ssh["name"], ssh["version"], ssh["upgrade"]), ("openssh", "9.2p1", "1:9.2p1-2+deb12u8"))
        self.assertEqual(items[("apt", "openssh-client")]["upgrade"], "?")
        self.assertEqual(items[("kernel", "linux-kernel")]["version"], "6.12.47+rpt-rpi-v8")
        kuma = items[("image", "uptime-kuma")]
        self.assertEqual((kuma["version"], kuma["pinned"], kuma["compose"], kuma["os"]),
                         ("2.49.6", True, "~/pi-base/docker-compose.yml", "alpine 3.22.2"))
        self.assertEqual(kuma["names"], ["uptime-kuma", "node.js"])
        self.assertEqual(items[("image", "adguard-home")]["version"], "v0.107.65")
        self.assertFalse(items[("image", "adguard-home")]["pinned"])
        self.assertNotIn(("image", "juice-shop"), items)    # Lab ausgenommen
        self.assertEqual(radar.host_items("pi-services", {"error": "weg"}), [])

    def test_upstream(self):
        self.assertEqual(radar.upstream("1:9.2p1-2+deb12u7"), "9.2p1")
        self.assertEqual(radar.upstream("3.0.17-1~deb12u2"), "3.0.17")
        self.assertEqual(radar.upstream("1.90.1"), "1.90.1")

    def test_pip_items_from_repo(self):
        d = Path(tempfile.mkdtemp())
        (d / "lab").mkdir(); (d / "tool").mkdir()
        (d / "lab" / "requirements.txt").write_text("opencv-python\n")
        (d / "tool" / "requirements.txt").write_text("aiohttp>=3.9\nPyYAML==6.0.2\n# x\nrequests[socks]==2.32.3\n")
        got = {(i["target"], i["pkg"], i["version"]) for i in radar.pip_items(d)}
        self.assertEqual(got, {("pi-base", "aiohttp", None), ("pi-base", "pyyaml", "6.0.2"),
                               ("pi-base", "requests", "2.32.3")})

    def test_build_inventory(self):
        local = lambda: HOST
        remote = lambda: {"error": "nicht erreichbar (TimeoutExpired)"}
        inv = radar.build_inventory(NOW, local, remote)
        self.assertTrue(any("pi-services" in f for f in inv["fehler"]))
        self.assertTrue(any(i["name"] == "openssh" for i in inv["items"]))
        self.assertEqual([i["id"] for i in inv["items"]], list(range(len(inv["items"]))))


def cands(inv=None):
    return {(c["adv"]["id"], c["target"]): c for c in radar.merge_same_cve(radar.match(all_advs(), inv or inventory()))}


class TestMatch(unittest.TestCase):

    def test_expected_hits(self):
        got = cands()
        self.assertIn(("CVE-2026-1001", "pi-base"), got)          # KEV OpenSSH
        self.assertIn(("CVE-2026-1002", "pi-base"), got)          # KEV Kernel (laut, aber KEV)
        self.assertNotIn(("CVE-2026-1003", "pi-base"), got)       # Windows Kernel
        self.assertNotIn(("CVE-2026-2001", "pi-base"), got)       # Kernel-NVD 7.8: Rauschen
        self.assertNotIn(("WID-SEC-2026-3", "pi-base"), got)      # Kernel BSI hoch: Rauschen
        self.assertIn(("WID-SEC-2026-4805", "pi-base"), got)      # BSI Uptime Kuma
        self.assertIn(("CVE-2026-2002", "pi-base"), got)          # Uptime Kuma < 2.50.0, wir 2.49.6
        self.assertNotIn(("CVE-2026-2003", "pi-base"), got)       # Uptime Kuma < 2.40.0: nicht betroffen
        self.assertNotIn(("CVE-2026-2005", "pi-base"), got)       # CVSS 5 ohne Produktdaten
        self.assertFalse(any(a == "WID-SEC-2026-4" for a, _ in got))   # Next.js steht nicht im Inventar
        self.assertFalse(any(a == "CVE-2026-3001" for a, _ in got))
        self.assertIn(("GHSA-bbbb", "pi-services"), got)
        ssh = got[("CVE-2026-1001", "pi-base")]
        self.assertEqual({x["item"]["pkg"] for x in ssh["items"]}, {"openssh-server", "openssh-client"})
        self.assertIsNone(ssh["items"][0]["decided"])            # Debian: KI entscheidet
        self.assertTrue(got[("CVE-2026-2002", "pi-base")]["items"][0]["decided"])

    def test_ghsa_version_decides(self):
        got = cands(inventory("3.13.3"))
        self.assertNotIn(("GHSA-bbbb", "pi-services"), got)
        got = cands(inventory("3.9.1"))
        self.assertTrue(got[("GHSA-bbbb", "pi-services")]["items"][0]["decided"])

    def test_ranges(self):
        self.assertTrue(radar.range_ok("15.1.0", ">= 15.0.0, < 15.5.9"))
        self.assertFalse(radar.range_ok("15.5.9", ">= 15.0.0, < 15.5.9"))
        self.assertFalse(radar.range_ok("14.2.0", ">= 15.0.0, < 15.5.9"))
        self.assertIsNone(radar.range_ok(None, "< 1"))
        self.assertTrue(radar.range_ok("1.0", "= 1.0"))
        info = {"versions": [{"version": "2.5.0", "lessThan": "2.5.0p21", "status": "affected"}], "default": "unaffected"}
        self.assertTrue(radar.nvd_versions_ok("2.5.0p3", info))
        self.assertFalse(radar.nvd_versions_ok("2.5.0p21", info))
        self.assertIsNone(radar.nvd_versions_ok(None, info))
        self.assertIsNone(radar.nvd_versions_ok("1.0", {"versions": [{"version": "1.0", "lessThan": "x",
                                                                      "status": "affected"}]}))

    def test_merge_prefers_kev(self):
        a = radar.adv("CVE-1", "NVD", "t", cvss=9.8, products=[("OpenBSD", "OpenSSH")])
        b = radar.adv("CVE-1", "KEV", "t", kev=True, products=[("OpenBSD", "OpenSSH")])
        got = radar.merge_same_cve(radar.match([a, b], inventory()))
        self.assertEqual([c["adv"]["source"] for c in got], ["KEV"])


class TestMessage(unittest.TestCase):
    def test_apt_fix_and_links(self):
        c = cands()[("CVE-2026-1001", "pi-base")]
        t = radar.message(c, {0: {"betroffen": "ja", "grund": "OpenSSH-Server läuft"}})
        first = t.splitlines()[0]
        self.assertTrue(first.startswith("🛰 CVE-2026-1001 (KEV) betrifft pi-base: openssh 9.2p1 → Fix: "
                                         "sudo apt update && sudo apt install --only-upgrade openssh-client openssh-server"))
        self.assertIn("🤖 OpenSSH-Server läuft", t)
        self.assertIn("security-tracker.debian.org/tracker/CVE-2026-1001", t)

    def test_unchecked(self):
        t = radar.message(cands()[("WID-SEC-2026-4805", "pi-base")], None, checked=False)
        self.assertIn("ungeprüft", t)
        self.assertIn("Image-Tag in ~/pi-base/docker-compose.yml anheben", t)

    def test_parse_verdicts(self):
        txt = 'Hier: {"ziele":[{"i":0,"betroffen":"nein","grund":"nur Windows"},{"i":5,"betroffen":"ja"},' \
              '{"i":1,"betroffen":"vielleicht"}]}'
        self.assertEqual(radar.parse_verdicts(txt, 2), {0: {"betroffen": "nein", "grund": "nur Windows"}})
        self.assertEqual(radar.parse_verdicts("kein json", 1), {})


class TestRun(Base):
    def fake_ai(self, answers):
        self.prompts = []

        def req(prompt, key, model):
            self.prompts.append((prompt, model))
            a = answers(prompt)
            return {"content": [{"type": "text", "text": json.dumps(a)}], "usage": {"input_tokens": 1000, "output_tokens": 100}}
        return req

    def run_(self, **kw):
        self.sent = getattr(self, "sent", [])
        kw.setdefault("send", lambda t: self.sent.append(t) or True)
        return radar.run(now=NOW, inv=inventory(), fetch=lambda inv, now: (all_advs(), {"KEV": {"ok": True, "n": 1}}),
                         conn=self.c, **kw)

    def test_ai_filters_and_dedupes(self):
        def answers(p):
            if "Kernel" in p:
                return {"ziele": [{"i": 0, "betroffen": "nein", "grund": "anderes Modul"}]}
            return {"ziele": [{"i": i, "betroffen": "ja", "grund": "passt"} for i in range(3)]}
        req = self.fake_ai(answers)
        res = self.run_(key="k", req=req)
        self.assertEqual(len(self.sent), 1)             # EINE Sammelnachricht je Lauf
        msg = self.sent[0]
        self.assertTrue(msg.startswith("🛰 Radar: "))
        self.assertIn("CVE-2026-1001", msg)
        self.assertNotIn("CVE-2026-1002", msg)          # KI: nein
        self.assertIn("CVE-2026-2002", msg)             # Version eindeutig, ohne KI
        self.assertLess(msg.index("CVE-2026-1001 (KEV)"), msg.index("CVE-2026-2002"))   # KEV zuerst
        self.assertLessEqual(len(msg.splitlines()), 8)
        self.assertEqual(res["verworfen_ki"], 1)
        self.assertEqual(self.c.execute("select sent from hits where adv='CVE-2026-1002'").fetchone()[0], -1)
        self.assertTrue(all(m == "claude-haiku-5-5" for _, m in self.prompts))
        self.assertGreater(radar.month_cost(self.c), 0)
        n_prompts, n_sent = len(self.prompts), len(self.sent)
        res2 = self.run_(key="k", req=req)
        self.assertEqual((len(self.prompts), len(self.sent), res2["neu"]), (n_prompts, n_sent, 0))

    def test_no_key_marks_unchecked(self):
        self.run_(key="")
        ssh = next(l for l in self.sent[0].splitlines() if "CVE-2026-1001" in l)
        self.assertIn("ungeprüft", ssh)
        self.assertEqual(self.c.execute("select verdict from hits where adv='CVE-2026-1001'").fetchone()[0], "ungeprüft")

    def test_budget_exhausted(self):
        radar.book(self.c, radar.BUDGET)
        req = self.fake_ai(lambda p: {"ziele": []})
        self.run_(key="k", req=req)
        self.assertEqual(self.prompts, [])
        self.assertTrue(any("ungeprüft" in t for t in self.sent))

    def test_ai_request_without_temperature(self):
        seen = {}

        class R:
            def read(self): return b'{"content": [], "usage": {}}'
            def __enter__(self): return self
            def __exit__(self, *a): pass
        orig = radar.urllib.request.urlopen
        radar.urllib.request.urlopen = lambda req, timeout=60: (seen.update(body=json.loads(req.data)), R())[1]
        try:
            radar.ai_request("p", "k", "claude-haiku-5-5")
        finally:
            radar.urllib.request.urlopen = orig
        self.assertNotIn("temperature", seen["body"])
        self.assertEqual(seen["body"]["model"], "claude-haiku-5-5")

    def test_dry_sends_and_stores_nothing(self):
        res = self.run_(dry=True, key="")
        self.assertEqual(self.sent, [])
        self.assertTrue(res["treffer"])
        self.assertEqual(self.c.execute("select count(*) from hits").fetchone()[0], 0)

    def test_mute_and_radar_off(self):
        radar.set_mode(mute_until=NOW + 3600)
        self.run_(key="")
        self.assertEqual(self.sent, [])
        self.assertGreaterEqual(self.c.execute("select count(*) from hits where sent=0").fetchone()[0], 3)
        self.assertEqual(radar.deliver_pending(self.c, send=self.sent.append, now=NOW + 60), 0)
        radar.set_mode(mute_until=0)
        got = []
        n = radar.deliver_pending(self.c, send=lambda t: got.append(t) or True, limit=2)
        self.assertEqual(len(got), 1)              # eine Nachricht: 2 Zeilen + „+N weitere: /radar“
        self.assertGreaterEqual(n, 3)
        self.assertEqual(len(got[0].splitlines()), 4)
        self.assertRegex(got[0].splitlines()[-1], r"^\+\d+ weitere: /radar$")
        self.assertEqual(self.c.execute("select count(*) from hits where sent=0").fetchone()[0], 0)
        radar.set_mode(radar=False)
        self.assertEqual(radar.run(conn=self.c, inv={"items": []})["skip"], "Radar aus (/mode)")

    def test_failed_send_stays_pending(self):
        self.run_(key="", send=lambda t: False)
        self.assertEqual(self.c.execute("select count(*) from hits where sent=1").fetchone()[0], 0)
        self.assertEqual(self.c.execute("select count(*) from hits where sent=2").fetchone()[0], 0)

    def test_lock(self):
        lock = radar.locked()
        try:
            self.assertEqual(radar.run(conn=self.c)["skip"], "läuft schon")
        finally:
            lock.close()

    def test_status_and_texts(self):
        self.run_(key="")
        s = radar.status_text(self.c)
        self.assertIn("Radar an", s)
        self.assertIn("KEV ✅", s)
        radar.save_inventory(inventory())
        t = radar.radar_text(self.c)
        self.assertIn("Treffer 30 T:", t)
        self.assertIn("📦 Inventar: pi-base", t)
        self.assertIn("pi-base: openssh 9.2p1", radar.inventory_text())


KERNEL_CVE = {"cve": {"id": "CVE-2026-9001", "vulnStatus": "Received",
                      "descriptions": [{"lang": "en", "value": "In the Linux kernel: nvmet-rdma: fix oob write"}],
                      "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]},
                      "affected": [{"affectedData": [
                          {"vendor": "Linux", "product": "Linux", "defaultStatus": "unaffected",
                           "programFiles": ["drivers/nvme/target/rdma.c"],
                           "versions": [{"version": "0d5e", "lessThan": "2328", "versionType": "git", "status": "affected"}]},
                          {"vendor": "Linux", "product": "Linux", "defaultStatus": "affected",
                           "programFiles": ["drivers/nvme/target/rdma.c"],
                           "versions": [{"version": "4.19", "status": "affected"},
                                        {"version": "0", "lessThan": "4.19", "versionType": "semver", "status": "unaffected"},
                                        {"version": "6.18.64", "lessThanOrEqual": "6.18.*", "versionType": "semver",
                                         "status": "unaffected"},
                                        {"version": "7.4-rc1", "lessThanOrEqual": "*", "versionType": "original_commit_for_fix",
                                         "status": "unaffected"}]}]}]}}


def kernel_inv(version="6.18.60+rpt-rpi-v8", inaktiv=None):
    d = {"pakete": {"dpkg": {}, "kernel": version, "kmod": {} if inaktiv is None else {"inaktiv": inaktiv}}}
    items = radar.host_items("pi-base", d)
    for i, it in enumerate(items):
        it["id"] = i
    return {"items": items, "fehler": []}


class TestStrict(unittest.TestCase):
    def kadv(self, files=None):
        a = radar.parse_nvd(json.dumps({"totalResults": 1, "vulnerabilities": [KERNEL_CVE]}))[0][0]
        if files is not None:
            a["files"] = files
        return a

    def test_parse_nvd_merges_blocks_and_files(self):
        a = self.kadv()
        self.assertEqual(a["files"], ["drivers/nvme/target/rdma.c"])
        v = a["versions"]["linux"]
        self.assertEqual(v["default"], "affected")
        self.assertFalse(any(e.get("versionType") == "git" for e in v["versions"]))

    def test_kernel_cna_versions(self):
        info = self.kadv()["versions"]["linux"]
        self.assertTrue(radar.nvd_versions_ok("6.18.60", info))     # 6.18-Zweig erst ab 6.18.64 repariert
        self.assertFalse(radar.nvd_versions_ok("6.18.64", info))
        self.assertFalse(radar.nvd_versions_ok("6.18.70", info))
        self.assertFalse(radar.nvd_versions_ok("4.14.1", info))      # vor Einführung
        self.assertEqual(radar.plain_version({"kind": "kernel", "version": "6.18.60+rpt-rpi-v8"}), "6.18.60")

    def test_kernel_version_and_module_filter(self):
        a = self.kadv()
        got = radar.match([a], kernel_inv())
        self.assertEqual(len(got), 1)
        self.assertTrue(got[0]["items"][0]["decided"])                      # Version belegt -> ohne KI
        self.assertEqual(radar.match([a], kernel_inv("6.18.66+rpt-rpi-v8")), [])          # schon repariert
        self.assertEqual(radar.match([a], kernel_inv(inaktiv=["drivers/nvme/target"])), [])  # Modul nicht geladen
        self.assertEqual(len(radar.match([a], kernel_inv(inaktiv=["fs/ceph"]))), 1)
        self.assertEqual(len(radar.match([self.kadv(files=[])], kernel_inv(inaktiv=["drivers/nvme/target"]))), 1)
        kev = dict(a, kev=True, source="KEV")
        self.assertEqual(len(radar.match([kev], kernel_inv(inaktiv=["drivers/nvme/target"]))), 1)  # KEV immer

    def test_text_only_needs_strong(self):
        inv = inventory()
        weak = radar.adv("CVE-2026-7001", "NVD", "x", "A flaw in OpenSSL before 9.9 allows DoS", cvss=None)
        hard = radar.adv("CVE-2026-7002", "NVD", "x", "A flaw in OpenSSL before 9.9 allows RCE", cvss=9.8)
        got = {c["adv"]["id"] for c in radar.match([weak, hard], inv)}
        self.assertEqual(got, {"CVE-2026-7002"})

    def test_decide_levels(self):
        c = cands()
        ssh = c[("CVE-2026-1001", "pi-base")]                       # KEV, Debian-Version unklar
        self.assertEqual(radar.decide(ssh, None)[0], "melden")
        bsi = c[("WID-SEC-2026-4805", "pi-base")]                   # BSI hoch, Version unklar
        self.assertEqual(radar.decide(bsi, None)[0], "leise")
        self.assertEqual(radar.decide(bsi, {0: {"betroffen": "unklar", "grund": ""}})[0], "leise")
        self.assertEqual(radar.decide(bsi, {0: {"betroffen": "ja", "grund": ""}})[0], "melden")
        self.assertEqual(radar.decide(bsi, {0: {"betroffen": "nein", "grund": ""}})[0], "weg")
        kuma = c[("CVE-2026-2002", "pi-base")]                      # NVD 9,4 + Version belegt
        self.assertEqual(radar.decide(kuma, None, backlog=True)[0], "melden")
        mid = dict(kuma, adv=dict(kuma["adv"], cvss=8.1))
        self.assertEqual(radar.decide(mid, None)[0], "melden")             # Version belegt
        self.assertEqual(radar.decide(mid, None, backlog=True)[0], "leise")  # Rückstau: nur ernst

    def test_backlog_flag(self):
        self.assertTrue(radar.nvd_backlog({"NVD": {"ok": True, "n": 1666}}))
        self.assertFalse(radar.nvd_backlog({"NVD": {"ok": True, "n": 650}}))
        self.assertFalse(radar.nvd_backlog({}))

    def test_digest_groups_same_fix(self):
        m = lambda t, p, lab="NVD 9,8": json.dumps({"label": lab, "prio": p, "what": "linux-kernel 6.18.60+rpt-rpi-v8",
                                                    "fix": "noch kein Kernel-Update (Tracker prüfen)", "target": t})
        rows = [(f"CVE-2026-{i}", t, "x", m(t, 280 - i)) for i in range(15) for t in ("pi-base", "pi-services")]
        rows.append(("CVE-2026-500", "pi-base", "x", json.dumps({"label": "KEV", "prio": 0, "what": "openssh 10.0p1",
                                                                "fix": "noch kein Debian-Update", "target": "pi-base"})))
        msg = radar.digest(rows)
        lines = msg.splitlines()
        self.assertEqual(lines[0], "🛰 Radar: 16 neue Treffer auf 2 Zielen")
        self.assertEqual(len(lines), 3)
        self.assertIn("CVE-2026-500 (KEV)", lines[1])                     # wichtigste zuerst
        self.assertIn("pi-base, pi-services: linux-kernel", lines[2])
        self.assertIn("+14 weitere", lines[2])
        many = [(f"CVE-{i}", "pi-base", "x", json.dumps({"label": "", "prio": i, "what": f"p{i}", "fix": "", "target": "pi-base"}))
                for i in range(20)]
        lines = radar.digest(many).splitlines()
        self.assertEqual(len(lines), 1 + radar.SHOW_MAX + 1)
        self.assertEqual(lines[-1], "+14 weitere: /radar")
        self.assertEqual(radar.digest([("CVE-1", "pi-base", "voller Text", None)]), "voller Text")   # einzeln: ganz


class TestRunStrict(Base):
    def test_one_message_quiet_and_backlog(self):
        sent = []
        st = {"NVD": {"ok": True, "n": 1666}}
        res = radar.run(now=NOW, inv=inventory(), conn=self.c, key="", send=lambda t: sent.append(t) or True,
                        fetch=lambda inv, now: (all_advs(), st))
        self.assertEqual(len(sent), 1)
        self.assertTrue(res["rueckstau"])
        self.assertGreaterEqual(res["leise"], 1)                   # BSI Uptime Kuma (Version unklar)
        self.assertNotIn("WID-SEC-2026-4805", sent[0])
        self.assertEqual(self.c.execute("select sent from hits where adv='WID-SEC-2026-4805'").fetchone()[0], -2)
        self.assertIn("leise", radar.radar_text(self.c))
        self.assertIn("NVD-Rückstau", radar.summary_line(res))
        self.assertEqual(radar.run(now=NOW, inv=inventory(), conn=self.c, key="", send=lambda t: sent.append(t) or True,
                                   fetch=lambda inv, now: (all_advs(), st))["neu"], 0)
        self.assertEqual(len(sent), 1)

    def test_dry_fresh_rebuilds_run(self):
        radar.run(now=NOW, inv=inventory(), conn=self.c, key="", send=lambda t: True,
                  fetch=lambda inv, now: (all_advs(), {}))
        res = radar.run(dry=True, fresh=True, now=NOW, inv=inventory(), conn=self.c, key="",
                        fetch=lambda inv, now: (all_advs(), {}))
        self.assertTrue(res["treffer"])
        self.assertTrue(res["nachricht"].startswith("🛰 Radar:"))


if __name__ == "__main__":
    unittest.main()
