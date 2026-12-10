# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
import json, os, signal, tempfile, unittest
from pathlib import Path

import scan

APT = """Listing...
openssl/stable-security 3.0.17-1~deb12u3 arm64 [upgradable from: 3.0.17-1~deb12u2]
libssl3/stable-security,stable 3.0.17-1~deb12u3 arm64 [upgradable from: 3.0.17-1~deb12u2]
raspi-firmware/stable 1:1.20250915-1 all [upgradable from: 1:1.20250430-4]
"""

SS = """tcp   LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*
tcp   LISTEN 0 4096 [::]:22 [::]:*
tcp   LISTEN 0 4096 0.0.0.0:3001 0.0.0.0:*
tcp   LISTEN 0 4096 100.64.0.10:53 0.0.0.0:*
tcp   LISTEN 0 4096 127.0.0.1:631 0.0.0.0:*
tcp   LISTEN 0 4096 [fd7a:115c:a1e0::1]:5900 [::]:*
tcp   ESTAB  0 0    10.0.0.2:22 10.0.0.20:5000
udp   UNCONN 0 0    0.0.0.0:5353 0.0.0.0:*
udp   UNCONN 0 0    *:41641 *:* users:(("tailscaled",pid=1,fd=3))
tcp   LISTEN 0 128  0.0.0.0:4444 0.0.0.0:*
tcp   LISTEN 0 128  127.0.0.53%lo:53 0.0.0.0:*
"""

AUTH = """Accepted publickey for pi from 100.64.0.10 port 50000 ssh2: ED25519 SHA256:x
Accepted publickey for pi from 10.0.0.20 port 50001 ssh2: ED25519 SHA256:y
Failed password for pi from 10.0.0.20 port 50002 ssh2
Invalid user admin from 203.0.113.9 port 4000
Failed password for invalid user admin from 203.0.113.9 port 4000 ssh2
pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9  user=root
Connection closed by 100.64.0.10 port 1 [preauth]
""".splitlines()


def trivy_report():
    return {"SchemaVersion": 2, "ArtifactName": "example/app:2.49.6", "Metadata": {"OS": {"Family": "alpine", "Name": "3.22"}},
            "Results": [
                {"Target": "app (alpine 3.22)", "Type": "alpine", "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2026-0001", "PkgName": "libcrypto3", "InstalledVersion": "3.5.0",
                     "FixedVersion": "3.5.1", "Severity": "CRITICAL", "Title": "openssl: bad"},
                    {"VulnerabilityID": "CVE-2026-0002", "PkgName": "busybox", "InstalledVersion": "1.37",
                     "FixedVersion": "", "Severity": "HIGH", "Title": "busybox: meh"},
                    {"VulnerabilityID": "CVE-2026-0003", "PkgName": "zlib", "InstalledVersion": "1",
                     "Severity": "MEDIUM"}]},
                {"Target": "usr/lib/node_modules/x/package.json", "Type": "node-pkg", "Vulnerabilities": [
                    {"VulnerabilityID": "GHSA-aaaa-bbbb-cccc", "PkgName": "x", "InstalledVersion": "1.0.0",
                     "FixedVersion": "1.0.1", "Severity": "HIGH", "Title": "x: proto pollution"},
                    {"VulnerabilityID": "CVE-2026-0001", "PkgName": "libcrypto3", "InstalledVersion": "3.5.0",
                     "FixedVersion": "3.5.1", "Severity": "CRITICAL"}]},
                {"Target": "app/config.py", "Class": "secret", "Secrets": [
                    {"RuleID": "github-pat", "Category": "GitHub", "Severity": "CRITICAL", "Title": "GitHub PAT",
                     "StartLine": 3, "Code": {"Lines": [{"Content": "TOKEN=ghp_****"}]}, "Match": "TOKEN=ghp_****"}]},
                {"Target": "app/Dockerfile", "Class": "config", "Misconfigurations": [
                    {"ID": "DS-0002", "Title": "Image user should not be 'root'", "Severity": "HIGH", "Status": "FAIL",
                     "Resolution": "Add 'USER <non root user name>' line to the Dockerfile"},
                    {"ID": "DS-0026", "Title": "No HEALTHCHECK defined", "Severity": "LOW", "Status": "FAIL"},
                    {"ID": "DS-0001", "Title": "latest tag", "Severity": "HIGH", "Status": "PASS"}]}]}


class AptTest(unittest.TestCase):
    def test_parse_security_and_other(self):
        d = scan.parse_apt(APT)
        self.assertEqual(d["total"], 3)
        self.assertEqual([s["pkg"] for s in d["security"]], ["openssl", "libssl3"])
        self.assertEqual(d["security"][0]["alt"], "3.0.17-1~deb12u2")
        self.assertEqual(d["other"], ["raspi-firmware"])

    def test_empty(self):
        self.assertEqual(scan.parse_apt("Listing...\n")["total"], 0)


class RebootTest(unittest.TestCase):
    def test_newer_kernel_same_flavour(self):
        dirs = ["6.12.25+rpt-rpi-v8", "6.12.47+rpt-rpi-v8", "6.12.47+rpt-rpi-2712"]
        self.assertEqual(scan.kernel_reboot("6.12.25+rpt-rpi-v8", dirs), "6.12.47+rpt-rpi-v8")
        self.assertIsNone(scan.kernel_reboot("6.12.47+rpt-rpi-v8", dirs))
        self.assertIsNone(scan.kernel_reboot("6.12.9+rpt-rpi-v8", ["6.12.9+rpt-rpi-2712"]))
        # numerisch, nicht alphabetisch: 6.12.100 > 6.12.47
        self.assertEqual(scan.kernel_reboot("6.12.47+rpt-rpi-v8", ["6.12.100+rpt-rpi-v8"]), "6.12.100+rpt-rpi-v8")


class PortTest(unittest.TestCase):
    def test_scope(self):
        for a, s in (("0.0.0.0", "alle"), ("*", "alle"), ("::", "alle"), ("127.0.0.53%lo", "localhost"), ("::1", "localhost"),
                     ("100.64.0.10", "tailscale"), ("fd7a:115c:a1e0::1", "tailscale"), ("10.0.0.95", "lan"),
                     ("172.18.0.1", "docker"), ("fe80::1%eth0", "lan"), ("8.8.8.8", "öffentlich")):
            self.assertEqual(scan.scope(a), s, a)

    def test_parse_ss_dedup_and_listen_only(self):
        ps = scan.parse_ss(SS)
        keys = [(p["proto"], p["port"], p["scope"]) for p in ps]
        self.assertEqual(keys.count(("tcp", 22, "alle")), 1)           # v4+v6 zusammengefasst
        self.assertNotIn(("tcp", 22, "lan"), keys)                       # ESTAB ignoriert
        self.assertIn(("udp", 41641, "alle"), keys)
        self.assertEqual(next(p for p in ps if p["port"] == 41641)["proc"], "tailscaled")
        self.assertIn(("tcp", 53, "localhost"), keys)
        self.assertIn(("tcp", 5900, "tailscale"), keys)

    def test_rate(self):
        r = lambda port, sc, owner="": scan.rate_port({"port": port, "scope": sc}, owner)[0]
        self.assertEqual(r(22, "alle"), "ok")
        self.assertEqual(r(3001, "alle"), "niedrig")
        self.assertEqual(r(4444, "alle"), "mittel")
        self.assertEqual(r(53, "alle"), "mittel")
        self.assertEqual(r(4444, "alle", "app"), "niedrig")
        self.assertEqual(r(5678, "tailscale"), "ok")
        self.assertEqual(r(631, "localhost"), "ok")
        self.assertEqual(r(8080, "öffentlich"), "hoch")


class SshTest(unittest.TestCase):
    def test_first_value_wins_and_defaults(self):
        files = [("/etc/ssh/sshd_config.d/10.conf", "PasswordAuthentication no\n"),
                 ("/etc/ssh/sshd_config", "# Kommentar\nPasswordAuthentication yes\nChallengeResponseAuthentication no\n"
                  "X11Forwarding yes\nMatch User bob\n  PasswordAuthentication yes\n")]
        d = scan.parse_sshd(files)
        self.assertEqual(d["passwordauthentication"], "no")
        self.assertEqual(d["quellen"]["passwordauthentication"], "/etc/ssh/sshd_config.d/10.conf")
        self.assertEqual(d["kbdinteractiveauthentication"], "no")
        self.assertEqual(d["permitrootlogin"], "prohibit-password")   # Standard
        self.assertTrue(d["match_bloecke"])

    def test_default_password_on(self):
        self.assertEqual(scan.parse_sshd([("x", "")])["passwordauthentication"], "yes")

    def test_include_resolved(self):
        d = Path(tempfile.mkdtemp())
        (d / "conf.d").mkdir()
        (d / "conf.d" / "a.conf").write_text("PasswordAuthentication no\n")
        (d / "main").write_text(f"Include {d}/conf.d/*.conf\nPasswordAuthentication yes\n")
        files, ok = scan.sshd_files(str(d / "main"))
        self.assertTrue(ok)
        self.assertEqual(scan.parse_sshd(files, ok)["passwordauthentication"], "no")
        files, ok = scan.sshd_files(str(d / "fehlt"))
        self.assertFalse(ok)

    def test_auth_log(self):
        a = scan.parse_auth(AUTH)
        self.assertEqual(a["ok"], {"publickey": 2})
        self.assertEqual(a["ok_quellen"], {"tailscale": 1, "lan": 1})
        self.assertEqual(a["fehl"], 4)
        self.assertEqual(a["fehl_quellen"]["203.0.113.9"], {"n": 3, "scope": "öffentlich"})
        self.assertEqual(a["fehl_quellen"]["10.0.0.20"]["scope"], "lan")


class DockerTest(unittest.TestCase):
    def test_container_facts_without_env(self):
        c = {"Name": "/adguard", "Config": {"Image": "adguard/adguardhome:latest", "User": "", "Env": ["SECRET=x"],
                                            "Labels": {"com.docker.compose.project.config_files": "/home/pi/pi-base/docker-compose.yml",
                                                       "com.docker.compose.service": "adguard",
                                                       "com.docker.compose.project": "pi-base"}},
             "HostConfig": {"NetworkMode": "host", "Privileged": False},
             "Mounts": [{"Source": "/var/run/docker.sock"}],
             "NetworkSettings": {"Ports": {"3001/tcp": [{"HostIp": "", "HostPort": "3001"}], "9/tcp": None}}}
        f = scan.container_facts(c)
        self.assertEqual(f["name"], "adguard")
        self.assertEqual(f["net"], "host")
        self.assertTrue(f["docker_sock"])
        self.assertEqual(f["user"], "root")
        self.assertEqual(f["ports"], [{"host_ip": "0.0.0.0", "host_port": "3001", "c": "3001/tcp"}])
        self.assertNotIn("SECRET", json.dumps(f))


class TrivyTest(unittest.TestCase):
    def test_summary_counts_dedup_and_order(self):
        s = scan.summarize_trivy(trivy_report())
        self.assertEqual((s["critical"], s["high"]), (1, 2))      # MEDIUM raus, doppelte CVE einmal
        self.assertEqual(s["fixbar"], 2)
        self.assertEqual(s["critical_fixbar"], 1)
        self.assertEqual(s["top"][0]["id"], "CVE-2026-0001")
        self.assertEqual(s["top"][-1]["id"], "CVE-2026-0002")    # ohne Fix zuletzt
        self.assertEqual(s["os"], "alpine 3.22")

    def test_secrets_never_contain_content(self):
        s = scan.summarize_trivy(trivy_report())
        self.assertEqual(s["secrets"], [{"datei": "app/config.py", "zeile": 3, "regel": "github-pat",
                                         "titel": "GitHub PAT", "sev": "CRITICAL"}])
        self.assertNotIn("ghp_", json.dumps(s))

    def test_misconfig_only_failed_high(self):
        m = scan.summarize_trivy(trivy_report())["misconfig"]
        self.assertEqual([x["id"] for x in m], ["DS-0002"])

    def test_empty_report(self):
        s = scan.summarize_trivy({"Results": None})
        self.assertEqual((s["critical"], s["high"], s["secrets"]), (0, 0, []))

    def test_trivy_cmd_low_priority(self):
        c = scan.trivy_cmd("image", "x")
        self.assertEqual(c[:3], ["nice", "-n", "19"])
        self.assertEqual(c[-2:], ["image", "x"])
        e = scan.trivy_env()
        self.assertEqual(e["GOMAXPROCS"], "2")
        self.assertEqual(e["TRIVY_DISABLE_TELEMETRY"], "true")


class FakeProc:
    def __init__(self):
        self.sig = []
    def poll(self):
        return None
    def send_signal(self, s):
        self.sig.append(s)


class ThermalTest(unittest.TestCase):
    def test_pause_and_resume(self):
        temps = iter([60, 78, 75, 69, 65])
        th = scan.Thermal(read_temp=lambda: next(temps))
        th.proc = FakeProc()
        for _ in range(5):
            th.step()
        self.assertEqual(th.proc.sig, [signal.SIGSTOP, signal.SIGCONT])
        self.assertEqual(th.max, 78)
        self.assertEqual(th.paused_s, 10)

    def test_stop_resumes_paused(self):
        th = scan.Thermal(read_temp=lambda: 80)
        th.proc = FakeProc()
        th.step()
        th.stop()
        self.assertEqual(th.proc.sig, [signal.SIGSTOP, signal.SIGCONT])


class PermTest(unittest.TestCase):
    def test_perm_issues(self):
        d = Path(tempfile.mkdtemp())
        a, b, c = d / "a.env", d / "b.env", d / "c.env"
        for p, m in ((a, 0o600), (b, 0o644), (c, 0o666)):
            p.write_text("x"); os.chmod(p, m)
        r = scan.perm_issues([a, b, c, d / "fehlt"])
        self.assertEqual([(Path(x["pfad"]).name, x["modus"], x["welt_schreibbar"]) for x in r],
                         [("b.env", "0o644", False), ("c.env", "0o666", True)])


if __name__ == "__main__":
    unittest.main()


class PsTest(unittest.TestCase):
    def test_lab_skipped(self):
        imgs, lab = scan.parse_ps("example/app:2.49.6|app|app\nbkimminich/juice-shop:v20.4.0|lab-juice-shop|lab\n"
                                  "adguard/adguardhome:latest|adguard|pi-base\nx|y|\n")
        self.assertEqual(imgs, {"example/app:2.49.6": ["app"], "adguard/adguardhome:latest": ["adguard"], "x": ["y"]})
        self.assertEqual(lab, ["lab-juice-shop"])


class TrivyRunTest(unittest.TestCase):
    """Scan-Fehler 26./29.11.: „DB: JSON unlesbar“ – download-db-only schreibt keinen Bericht."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self._old = (scan.DATA, scan.TRIVY)
        scan.DATA = self.tmp
        (self.tmp / "tmp").mkdir()
        scan.TRIVY = self.tmp / "trivy"
        scan.TRIVY.write_text("#!/bin/sh\n"
                              "case \"$*\" in *--download-db-only*) [ -z \"${*##*--format*}\" ] && exit 9; exit 0;; esac\n"
                              "out=''; prev=''; for a in \"$@\"; do [ \"$prev\" = --output ] && out=$a; prev=$a; done\n"
                              "echo '{\"Results\": []}' > \"$out\"\n")
        scan.TRIVY.chmod(0o755)
        self.th = scan.Thermal() if hasattr(scan, "Thermal") else None

    def tearDown(self):
        scan.DATA, scan.TRIVY = self._old

    def test_db_download_needs_no_json(self):
        self.assertEqual(scan.run_trivy(["image", "--download-db-only"], self.th, 30, want_json=False), (0, None, ""))
        rc, rep, err = scan.run_trivy(["image", "x"], self.th, 30)
        self.assertEqual((rc, rep, err), (0, {"Results": []}, ""))

    def test_err_line_prefers_fatal(self):
        err = ("2026-11-29T16:45:01Z\tINFO\tDownloading DB\n2026-11-29T16:45:09Z\tFATAL\tinit error: DB error: "
               "failed to download vulnerability DB\n  * context deadline exceeded\n")
        self.assertEqual(scan.err_line(err), "FATAL\tinit error: DB error: failed to download vulnerability DB")
        self.assertEqual(scan.err_line(""), "Fehler")


class KernelModulesTest(unittest.TestCase):
    def test_inactive_dirs(self):
        d = Path(tempfile.mkdtemp())
        base = d / "6.18.60+rpt-rpi-v8"
        base.mkdir()
        (base / "modules.dep").write_text(
            "kernel/drivers/nvme/target/nvmet-rdma.ko.xz: kernel/drivers/nvme/target/nvmet.ko.xz\n"
            "kernel/drivers/nvme/target/nvmet.ko.xz:\n"
            "kernel/net/ipv6/netfilter/nf_defrag_ipv6.ko.xz:\n"
            "kernel/fs/ceph/ceph.ko.xz: kernel/net/ceph/libceph.ko.xz\n"
            "kernel/net/ceph/libceph.ko.xz:\n"
            "kernel/block/bfq.ko.xz:\n")
        (base / "modules.builtin").write_text("kernel/fs/ext4/ext4.ko\n")
        proc = d / "modules"
        proc.write_text("nf_defrag_ipv6 24576 1 nf_conntrack, Live 0x0\n")
        km = scan.kernel_modules("6.18.60+rpt-rpi-v8", root=str(d), proc=str(proc))
        self.assertEqual(km, {"inaktiv": ["drivers/nvme/target", "fs/ceph", "net/ceph"], "geladen": 1})
        self.assertEqual(scan.kernel_modules("fehlt", root=str(d), proc=str(proc)), {})
