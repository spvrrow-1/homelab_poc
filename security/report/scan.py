#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Sicherheits-Sammler für einen Pi (nur Standardbibliothek, kein sudo).

  python3 scan.py quick   System-Checks jetzt + letzter Trivy-Stand -> JSON auf stdout
                          (pi-base lokal, pi-services über agent.sh secscan per SSH)
  python3 scan.py full    Trivy-Scan (alle laufenden Images; auf pi-base zusätzlich das homelab-Repo)
                          -> ~/secreport-data/trivy.json (cron So 16:30/16:45)

Trivy läuft mit nice/ionice, GOMAXPROCS=2 und Temperaturbremse (pausiert ab 77 °C, weiter ab 70 °C).
DB-Cache und Temp-Dateien auf der SSD (~/secreport-data). Keine Secrets in der Ausgabe:
Secret-Funde nur mit Regel, Datei und Zeile, nie mit Inhalt.
"""
import glob, ipaddress, json, os, re, shlex, signal, subprocess, sys, threading, time
from pathlib import Path

HOME = Path.home()
DATA = Path(os.environ.get("SECREPORT_DATA", HOME / "secreport-data"))
TRIVY = DATA / "bin" / "trivy"
TRIVY_OUT = DATA / "trivy.json"
REPO = HOME / "homelab"
SEVS = ("CRITICAL", "HIGH")
TOP = 12                    # so viele Schwachstellen je Ziel landen in den Rohdaten
HOT, COOL = 77.0, 70.0      # Temperaturbremse (°C)
IMAGE_TIMEOUT = 25 * 60
TOTAL_CAP = 75 * 60
LAB_PROJECTS = {"lab"}      # Übungs-Lab (lab/): absichtlich verwundbar -> kein Trivy, keine Lücken-Bewertung


# ---------- kleine Helfer ----------
def sh(cmd, timeout=30, env=None):
    """-> (rc, stdout, stderr); nie Exception."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, "", type(e).__name__


def read(path, default=""):
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return default


def temp():
    t = read("/sys/class/thermal/thermal_zone0/temp").strip()
    try:
        return round(int(t) / 1000, 1)
    except ValueError:
        return None


# ---------- apt ----------
APT_RE = re.compile(r"^(?P<name>[^/\s]+)/(?P<suites>\S+)\s+(?P<new>\S+)\s+(?P<arch>\S+)(?:\s+\[upgradable from: (?P<old>[^\]]+)\])?")


def parse_apt(text):
    """Ausgabe von `apt list --upgradable` -> {total, security:[…], other:[…]}."""
    sec, other = [], []
    for line in text.splitlines():
        m = APT_RE.match(line.strip())
        if not m or line.startswith(("Listing", "Auflistung", "WARNING")):
            continue
        item = {"pkg": m["name"], "neu": m["new"], "alt": m["old"] or ""}
        (sec if any(s.endswith("-security") for s in m["suites"].split(",")) else other).append(item)
    return {"total": len(sec) + len(other), "security_n": len(sec), "security": sec[:25],
            "other": [o["pkg"] for o in other][:25]}


def apt_info(now=None):
    now = now or time.time()
    rc, out, _ = sh(["apt", "list", "--upgradable"], timeout=60)
    d = parse_apt(out) if rc == 0 else {"error": "apt list fehlgeschlagen"}
    lists = glob.glob("/var/lib/apt/lists/*Release")
    d["lists_age_days"] = round((now - max(os.path.getmtime(f) for f in lists)) / 86400, 1) if lists else None
    rc, out, _ = sh(["dpkg-query", "-W", "-f=${Status}", "unattended-upgrades"], timeout=10)
    d["unattended"] = rc == 0 and "install ok installed" in out
    auto = " ".join(read(f) for f in glob.glob("/etc/apt/apt.conf.d/*"))
    d["auto_lists"] = bool(re.search(r'Update-Package-Lists\s+"?1', auto))
    return d


# ---------- Neustart ----------
def _vkey(v):
    return [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", v)]


def kernel_reboot(running, module_dirs):
    """Neuerer Kernel derselben Variante installiert als der laufende? -> neuester Name oder None."""
    m = re.match(r"^[\d.]+(.*)$", running)
    flavour = m.group(1) if m else ""
    same = [d for d in module_dirs if re.match(r"^[\d.]+(.*)$", d) and re.match(r"^[\d.]+(.*)$", d).group(1) == flavour]
    if not same:
        return None
    newest = max(same, key=_vkey)
    return newest if _vkey(newest) > _vkey(running) else None


def reboot_info():
    up = read("/proc/uptime").split()
    newer = kernel_reboot(os.uname().release, [p.name for p in Path("/lib/modules").glob("*") if p.is_dir()])
    flag = Path("/var/run/reboot-required").exists()
    pkgs = read("/var/run/reboot-required.pkgs").split()
    return {"uptime_days": round(float(up[0]) / 86400, 1) if up else None, "kernel": os.uname().release,
            "kernel_newer": newer, "required": bool(flag or newer), "pkgs": pkgs[:10]}


# ---------- Ports ----------
KNOWN = {22: "SSH", 53: "DNS (AdGuard)", 67: "DHCP", 68: "DHCP-Client", 80: "HTTP", 123: "NTP", 323: "chrony",
         443: "HTTPS", 546: "DHCPv6", 631: "CUPS (Drucker)", 3000: "AdGuard-Setup", 3001: "Uptime Kuma",
         5353: "mDNS (avahi)", 5900: "VNC", 41641: "Tailscale"}
# Dienste, die im LAN lauschen dürfen (Protokoll braucht es oder harmlos)
LAN_OK = {22, 68, 546, 123, 323, 5353, 41641}
TS4, TS6 = ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48")
DOCKER = ipaddress.ip_network("172.16.0.0/12")
LAN_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "192.168.0.0/16", "169.254.0.0/16", "fe80::/10", "fc00::/7")]


def scope(addr):
    """Adresse -> alle | localhost | tailscale | lan | docker | öffentlich."""
    a = addr.split("%")[0].strip("[]")
    if a in ("*", "0.0.0.0", "::", ""):
        return "alle"
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return "?"
    if ip.is_loopback:
        return "localhost"
    if ip in TS4 or ip in TS6:
        return "tailscale"
    if ip.version == 4 and ip in DOCKER:
        return "docker"
    if any(ip in n for n in LAN_NETS if n.version == ip.version):
        return "lan"
    return "öffentlich"


def parse_ss(text):
    """`ss -H -tulpn` -> [{proto, addr, port, scope, proc}] (doppelte v4/v6-Einträge zusammengefasst)."""
    out, seen = [], set()
    for line in text.splitlines():
        p = line.split()
        if len(p) < 5 or p[0] not in ("tcp", "udp"):
            continue
        if p[0] == "tcp" and p[1] != "LISTEN":
            continue
        local = p[4]
        addr, _, port = local.rpartition(":")
        if not port.isdigit():
            continue
        proc = re.search(r'users:\(\("([^"]+)"', " ".join(p[6:]))
        e = {"proto": p[0], "addr": addr.split("%")[0].strip("[]") or "*", "port": int(port), "scope": scope(addr),
             "proc": proc.group(1) if proc else ""}
        key = (e["proto"], e["port"], e["scope"])
        if key in seen:
            continue
        seen.add(key)
        out.append(e)
    return sorted(out, key=lambda e: (e["port"], e["proto"]))


def rate_port(e, owner=""):
    """Bewertung eines lauschenden Ports -> (stufe, text). Stufen: hoch|mittel|niedrig|ok."""
    name = owner or KNOWN.get(e["port"], "")
    sc = e["scope"]
    if sc in ("localhost", "docker"):
        return "ok", "nur lokal"
    if sc == "tailscale":
        return "ok", "nur Tailscale"
    if sc == "öffentlich":
        return "hoch", "an öffentlicher IP"
    if e["port"] in LAN_OK:
        return "ok", "LAN nötig/üblich"
    if not name:
        return "mittel", "unbekannter Dienst im ganzen LAN"
    if e["port"] == 53:
        return "mittel", "DNS im ganzen LAN (soll nur Tailscale)"
    return "niedrig", "im ganzen LAN erreichbar"


# ---------- SSH ----------
SSHD_DEFAULTS = {"passwordauthentication": "yes", "permitrootlogin": "prohibit-password",
                 "pubkeyauthentication": "yes", "kbdinteractiveauthentication": "yes",
                 "permitemptypasswords": "no", "x11forwarding": "no", "maxauthtries": "6"}
SSHD_KEYS = set(SSHD_DEFAULTS) | {"port", "listenaddress", "allowusers", "challengeresponseauthentication"}


def parse_sshd(files, readable=True):
    """files: [(pfad, text)] in Leserichtung (Include schon aufgelöst). sshd nimmt den ERSTEN Wert.
    -> {werte…, quellen, match_bloecke, lesbar}"""
    vals, src, match = {}, {}, False
    for path, text in files:
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            k, _, v = line.partition(" ") if " " in line else line.partition("\t")
            k, v = k.lower(), v.strip().strip('"')
            if k == "match":
                match = True
                break          # Rest der Datei gilt nur für Match-Blöcke
            if k == "challengeresponseauthentication":
                k = "kbdinteractiveauthentication"
            if k in SSHD_KEYS and k not in vals:
                vals[k] = v.lower() if k not in ("allowusers", "listenaddress") else v
                src[k] = path
    eff = {k: vals.get(k, d) for k, d in SSHD_DEFAULTS.items()}
    for k in ("port", "listenaddress", "allowusers"):
        if k in vals:
            eff[k] = vals[k]
    eff["quellen"] = {k: src[k] for k in src}
    eff["match_bloecke"] = match
    eff["lesbar"] = readable
    return eff


def sshd_files(main="/etc/ssh/sshd_config"):
    """Liest sshd_config mit Include (Debian: sshd_config.d/*.conf zuerst). -> ([(pfad, text)], alles_lesbar)"""
    out, ok = [], True

    def load(path, depth=0):
        nonlocal ok
        try:
            text = Path(path).read_text(errors="replace")
        except OSError:
            ok = False
            return
        buf = []
        for line in text.splitlines():
            s = line.split("#", 1)[0].strip()
            if s.lower().startswith("include ") and depth < 3:
                if buf:
                    out.append((path, "\n".join(buf))); buf = []
                for pat in shlex.split(s[8:]):
                    pat = pat if pat.startswith("/") else f"/etc/ssh/{pat}"
                    for f in sorted(glob.glob(pat)):
                        load(f, depth + 1)
            else:
                buf.append(line)
        if buf:
            out.append((path, "\n".join(buf)))

    load(main)
    return out, ok


FAIL_RES = [re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"),
            re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>\S+)"),
            re.compile(r"authentication failure;.*rhost=(?P<ip>\S+)(?:\s+user=(?P<user>\S+))?")]
OK_RE = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+)")


def parse_auth(lines):
    """sshd-Logzeilen -> {fehl, fehl_quellen:{ip:{n, scope}}, ok:{methode:n}, ok_quellen:{scope:n}}"""
    fails, srcs, ok, ok_src = 0, {}, {}, {}
    for line in lines:
        m = OK_RE.search(line)
        if m:
            ok[m["method"]] = ok.get(m["method"], 0) + 1
            s = scope(m["ip"])
            ok_src[s] = ok_src.get(s, 0) + 1
            continue
        for r in FAIL_RES:
            m = r.search(line)
            if m:
                if r is FAIL_RES[1] and "Failed" in line:
                    break       # schon von Regel 1 gezählt
                fails += 1
                ip = m["ip"]
                e = srcs.setdefault(ip, {"n": 0, "scope": scope(ip)})
                e["n"] += 1
                break
    top = dict(sorted(srcs.items(), key=lambda kv: -kv[1]["n"])[:10])
    return {"fehl": fails, "fehl_quellen": top, "ok": ok, "ok_quellen": ok_src}


def auth_info(days=7):
    grp = set(groups())
    may = os.getuid() == 0 or bool(grp & {"adm", "systemd-journal", "wheel"})
    rc, out, err = sh(["journalctl", "--no-pager", "-o", "cat", "--since", f"-{days}d",
                       "-u", "ssh.service", "-u", "sshd.service"], timeout=60)
    text = out + err
    no_perm = ("insufficient permissions" in text or "not seeing messages from other users" in text
               or "No journal files were opened" in text)
    if rc == 0 and may and not no_perm:
        d = parse_auth(out.splitlines())
        d.update(lesbar=True, quelle="journal", tage=days)
        return d
    for f in ("/var/log/auth.log",):
        if os.access(f, os.R_OK):
            d = parse_auth(read(f).splitlines()[-20000:])
            d.update(lesbar=True, quelle=f, tage=None)
            return d
    return {"lesbar": False, "hinweis": "Journal nicht lesbar: sudo bash ~/homelab/ops/tools/secreport-setup.sh"}


# ---------- Docker ----------
def docker_info():
    rc, out, _ = sh(["docker", "ps", "-q"], timeout=20)
    ids = out.split()
    if rc != 0:
        return {"error": "docker nicht lesbar"}
    if not ids:
        return {"containers": []}
    rc, out, _ = sh(["docker", "inspect", *ids], timeout=30)
    try:
        return {"containers": [container_facts(c) for c in json.loads(out)]}
    except ValueError:
        return {"error": "docker inspect unlesbar"}


def container_facts(c):
    """docker-inspect-Objekt -> knappe Fakten (ohne Umgebungsvariablen!)."""
    hc, cfg, lab = c.get("HostConfig") or {}, c.get("Config") or {}, (c.get("Config") or {}).get("Labels") or {}
    mounts = [m.get("Source", "") for m in c.get("Mounts") or []]
    ports = []
    for cport, binds in ((c.get("NetworkSettings") or {}).get("Ports") or {}).items():
        for b in binds or []:
            ports.append({"host_ip": b.get("HostIp") or "0.0.0.0", "host_port": b.get("HostPort"), "c": cport})
    return {"name": (c.get("Name") or "").lstrip("/"), "image": cfg.get("Image", ""),
            "privileged": bool(hc.get("Privileged")), "net": hc.get("NetworkMode", ""),
            "pid_host": hc.get("PidMode") == "host", "cap_add": hc.get("CapAdd") or [],
            "docker_sock": any(m.rstrip("/").endswith("docker.sock") for m in mounts),
            "user": cfg.get("User") or "root", "ports": ports,
            "compose_file": (lab.get("com.docker.compose.project.config_files") or "").split(",")[0],
            "compose_service": lab.get("com.docker.compose.service", ""),
            "compose_project": lab.get("com.docker.compose.project", ""),
            "version": lab.get("org.opencontainers.image.version", "")}   # für security/radar.py


# ---------- Paketversionen (Inventar für security/radar.py) ----------
RADAR_PKGS = ("openssh-server", "openssh-client", "openssl", "libssl3", "libssl3t64", "python3", "sudo", "systemd",
              "libc6", "curl", "libcurl4", "libcurl4t64", "git", "rsync", "docker-ce", "docker.io", "containerd.io",
              "containerd", "runc", "tailscale")


def parse_dpkg(text):
    """`dpkg-query -W -f='${db:Status-Abbrev}\\t${Package}\\t${Version}\\n'` -> {paket: version} (nur installierte)."""
    out = {}
    for line in text.splitlines():
        p = line.split("\t")
        if len(p) == 3 and p[0].startswith("ii"):
            out[p[1]] = p[2]
    return out


def packages():
    """Versionen sicherheitsrelevanter Pakete + Kernel + OS (ohne sudo)."""
    rc, out, _ = sh(["dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Package}\t${Version}\n", *RADAR_PKGS], timeout=20)
    osr = {}
    for line in read("/etc/os-release").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            osr[k] = v.strip('"')
    return {"dpkg": parse_dpkg(out), "kernel": os.uname().release, "os": osr.get("PRETTY_NAME", ""),
            "arch": os.uname().machine, "kmod": kernel_modules()}


def _kdir(path):
    """'kernel/drivers/nvme/target/nvmet-rdma.ko.xz:' -> 'drivers/nvme/target'"""
    p = re.sub(r"^kernel/", "", path.split(":", 1)[0].strip())
    return p.rsplit("/", 1)[0] if "/" in p else ""


def _kname(path):
    return re.sub(r"\.ko(\.\w+)?$", "", path.split(":", 1)[0].strip().rsplit("/", 1)[-1]).replace("-", "_")


def kernel_modules(rel=None, root="/lib/modules", proc="/proc/modules"):
    """Kernel-Quellordner, deren Module weder geladen noch fest eingebaut sind -> {"inaktiv": [...], "geladen": n}.
    Das CVE-Radar blendet Kernel-Lücken aus, deren Dateien nur in solchen Ordnern liegen (z. B. drivers/nvme/target,
    fs/ceph auf einem Pi). Nur Ordner ab Tiefe 2 (block/, fs/, net/ enthalten auch fest eingebauten Kerncode).
    {} = nicht lesbar (dann filtert das Radar nicht)."""
    base = Path(root) / (rel or os.uname().release)
    dep = read(base / "modules.dep")
    if not dep.strip():
        return {}
    by_name, modular = {}, set()
    for line in dep.splitlines():
        if line.strip():
            d = _kdir(line)
            modular.add(d)
            by_name[_kname(line)] = d
    active = {_kdir(l) for l in read(base / "modules.builtin").splitlines() if l.strip()}
    loaded = [l.split(" ", 1)[0].replace("-", "_") for l in read(proc).splitlines() if l.strip()]
    active |= {by_name[n] for n in loaded if n in by_name}
    return {"inaktiv": sorted(d for d in modular - active if d.count("/") >= 1), "geladen": len(loaded)}


# ---------- Dateirechte / Sonstiges ----------
def perm_issues(paths):
    """Secret-Dateien, die Gruppe/andere lesen oder schreiben dürfen -> [{pfad, modus}]"""
    out = []
    for p in paths:
        try:
            st = os.stat(p)
        except OSError:
            continue
        if st.st_mode & 0o077:
            out.append({"pfad": str(p).replace(str(HOME), "~", 1), "modus": oct(st.st_mode & 0o777),
                        "welt_schreibbar": bool(st.st_mode & 0o002)})
    return out


def secret_files():
    fs = list((HOME / ".config/homelab").glob("*.env"))
    ssh = HOME / ".ssh"
    fs += [p for p in ssh.glob("*") if p.is_file() and not p.name.endswith(".pub")
           and p.name not in ("known_hosts", "known_hosts.old", "authorized_keys", "config")]
    return [p for p in fs if p.exists()]


def ak_info():
    """authorized_keys: Anzahl, davon eingeschränkt (command=/restrict). Keine Kommentare/Schlüssel ausgeben."""
    n = r = 0
    for line in read(HOME / ".ssh/authorized_keys").splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            n += 1
            r += ("command=" in s.split(" ssh-")[0]) or s.startswith("restrict")
    return {"keys": n, "eingeschraenkt": r}


def tailscale_info():
    rc, out, _ = sh(["tailscale", "serve", "status", "--json"], timeout=10)
    funnel = None
    if rc == 0:
        try:
            funnel = any((json.loads(out or "{}").get("AllowFunnel") or {}).values())
        except ValueError:
            funnel = None
    rc, out, _ = sh(["ip", "-4", "-o", "addr", "show", "tailscale0"], timeout=5)
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", out)
    return {"ip": m.group(1) if m else None, "funnel": funnel}


def firewall_info():
    if not Path("/usr/sbin/ufw").exists():
        return {"ufw": "nicht installiert"}
    return {"ufw": "an" if re.search(r"^ENABLED=yes", read("/etc/ufw/ufw.conf"), re.M) else "aus"}


def groups():
    rc, out, _ = sh(["id", "-nG"], timeout=5)
    return out.split()


# ---------- Trivy ----------
def _sev_counts(items):
    c = {"CRITICAL": 0, "HIGH": 0}
    for v in items:
        if v.get("Severity") in c:
            c[v["Severity"]] += 1
    return c


def summarize_vulns(results, top=TOP):
    vulns = []
    for r in results or []:
        for v in r.get("Vulnerabilities") or []:
            if v.get("Severity") in SEVS:
                vulns.append({"id": v.get("VulnerabilityID"), "pkg": v.get("PkgName"), "ist": v.get("InstalledVersion"),
                              "fix": v.get("FixedVersion") or "", "sev": v.get("Severity"),
                              "titel": (v.get("Title") or "")[:90], "typ": r.get("Type", "")})
    uniq = {}
    for v in vulns:
        uniq.setdefault((v["id"], v["pkg"]), v)
    vulns = list(uniq.values())
    vulns.sort(key=lambda v: (v["sev"] != "CRITICAL", not v["fix"], v["id"] or ""))
    return {"critical": sum(v["sev"] == "CRITICAL" for v in vulns), "high": sum(v["sev"] == "HIGH" for v in vulns),
            "fixbar": sum(bool(v["fix"]) for v in vulns),
            "critical_fixbar": sum(bool(v["fix"]) and v["sev"] == "CRITICAL" for v in vulns), "top": vulns[:top]}


def summarize_trivy(report, top=TOP):
    """Trivy-JSON (SchemaVersion 2) -> knappe Zusammenfassung. Secrets ohne Inhalt."""
    res = report.get("Results") or []
    d = summarize_vulns(res, top)
    secrets, mis = [], []
    for r in res:
        for s in r.get("Secrets") or []:
            secrets.append({"datei": r.get("Target"), "zeile": s.get("StartLine"), "regel": s.get("RuleID"),
                            "titel": s.get("Title"), "sev": s.get("Severity")})
        for m in r.get("Misconfigurations") or []:
            if m.get("Status", "FAIL") == "FAIL" and m.get("Severity") in SEVS:
                mis.append({"datei": r.get("Target"), "id": m.get("ID") or m.get("AVDID"), "titel": m.get("Title"),
                            "sev": m.get("Severity"), "loesung": (m.get("Resolution") or "")[:120]})
    d["secrets"], d["misconfig"] = secrets[:20], mis[:20]
    d["os"] = "{Family} {Name}".format(**((report.get("Metadata") or {}).get("OS") or {"Family": "", "Name": ""})).strip()
    return d


class Thermal(threading.Thread):
    """Misst alle 5 s die Temperatur; pausiert den laufenden Prozess (SIGSTOP) ab HOT, weiter (SIGCONT) unter COOL."""

    def __init__(self, read_temp=temp, interval=5):
        super().__init__(daemon=True)
        self.read_temp, self.interval = read_temp, interval
        self.proc, self.max, self.paused_s, self.paused = None, None, 0.0, False
        self._stop = threading.Event()

    def step(self):
        t = self.read_temp()
        if t is not None:
            self.max = t if self.max is None else max(self.max, t)
        p = self.proc
        if p is None or p.poll() is not None:
            self.paused = False
            return t
        if t is not None and not self.paused and t >= HOT:
            p.send_signal(signal.SIGSTOP); self.paused = True
        elif self.paused and (t is None or t <= COOL):
            p.send_signal(signal.SIGCONT); self.paused = False
        if self.paused:
            self.paused_s += self.interval
        return t

    def run(self):
        while not self._stop.wait(self.interval):
            try:
                self.step()
            except Exception:
                pass

    def stop(self):
        self._stop.set()
        if self.paused and self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGCONT)


def trivy_env():
    e = dict(os.environ, GOMAXPROCS="2", TMPDIR=str(DATA / "tmp"), TRIVY_DISABLE_TELEMETRY="true",
             TRIVY_SKIP_VERSION_CHECK="true", TRIVY_NO_PROGRESS="true", TRIVY_CACHE_DIR=str(DATA / "cache"))
    return e


def trivy_cmd(*args):
    base = ["nice", "-n", "19"]
    if Path("/usr/bin/ionice").exists():
        base += ["ionice", "-c", "3"]
    return base + [str(TRIVY), *args]


def err_line(err):
    """Aussagekräftigste Zeile aus Trivys stderr (FATAL/ERROR vor der letzten Zeile)."""
    lines = [l.strip() for l in (err or "").strip().splitlines() if l.strip()]
    best = next((l for l in reversed(lines) if re.search(r"FATAL|ERROR|error", l)), lines[-1] if lines else "Fehler")
    return re.sub(r"^\S+T\S+\s+", "", best)[:200]     # Zeitstempel vorne weg


def run_trivy(args, thermal, timeout, want_json=True):
    """Trivy als Unterprozess (Temperaturbremse aktiv). -> (rc, json|None, fehler)
    want_json=False (z. B. --download-db-only): es entsteht kein Bericht, rc 0 genügt."""
    out = DATA / "tmp" / "trivy-out.json"
    out.unlink(missing_ok=True)
    extra = ["--format", "json", "--output", str(out)] if want_json else []
    try:
        p = subprocess.Popen(trivy_cmd(*args, *extra), env=trivy_env(),
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    except OSError as e:
        return 127, None, type(e).__name__
    thermal.proc = p
    try:
        _, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill(); p.communicate()
        return 124, None, "Zeitlimit"
    finally:
        thermal.proc = None
    if p.returncode != 0:
        return p.returncode, None, err_line(err)
    if not want_json:
        return 0, None, ""
    try:
        return 0, json.loads(out.read_text()), ""
    except (OSError, ValueError):
        return 1, None, "JSON unlesbar"
    finally:
        out.unlink(missing_ok=True)


def parse_ps(text):
    """`docker ps --format '{{.Image}}|{{.Names}}|{{.Label "com.docker.compose.project"}}'` -> ({image: [namen]}, [lab-namen])"""
    imgs, lab = {}, []
    for line in text.splitlines():
        img, name, proj = (line.split("|") + ["", ""])[:3]
        if not img:
            continue
        if proj in LAB_PROJECTS:
            lab.append(name)
        else:
            imgs.setdefault(img, []).append(name)
    return imgs, lab


def running_images():
    rc, out, _ = sh(["docker", "ps", "--format", '{{.Image}}|{{.Names}}|{{.Label "com.docker.compose.project"}}'],
                    timeout=20)
    return parse_ps(out)


def full(host=None):
    """Trivy-Scan aller laufenden Images (+ Repo auf pi-base) -> trivy.json"""
    host = host or os.uname().nodename
    if not TRIVY.exists():
        print("trivy fehlt (security/report/install.sh)"); return 1
    (DATA / "tmp").mkdir(parents=True, exist_ok=True)
    (DATA / "cache").mkdir(parents=True, exist_ok=True)
    t0, th = time.time(), Thermal()
    th.start()
    res = {"host": host, "start": int(t0), "temp_start": temp(), "images": {}, "repo": None, "fehler": []}
    _, ver, _ = sh([str(TRIVY), "--version"], timeout=20)
    res["trivy"] = (ver.splitlines() or [""])[0]
    # früher mit --format json: download-db-only schreibt keinen Bericht -> Schein-Fehler „DB: JSON unlesbar“
    rc, _, err = run_trivy(["image", "--download-db-only"], th, 15 * 60, want_json=False)
    if rc != 0:
        res["fehler"].append(f"DB: {err}")
    common = ["--skip-db-update", "--timeout", "20m", "--parallel", "1", "--quiet"]
    imgs, res["lab_uebersprungen"] = running_images()
    for img, names in imgs.items():
        if time.time() - t0 > TOTAL_CAP:
            res["fehler"].append(f"{img}: übersprungen (Gesamtzeit)"); continue
        s = time.time()
        rc, rep, err = run_trivy(["image", "--image-src", "docker", "--scanners", "vuln", *common, img], th, IMAGE_TIMEOUT)
        if rc == 0 and rep is not None:
            d = summarize_trivy(rep)
            d.update(container=names, dauer_s=round(time.time() - s))
            res["images"][img] = d
        else:
            res["fehler"].append(f"{img}: {err}")
        print(f"{img}: {round(time.time() - s)} s, {temp()} °C", flush=True)
    if REPO.joinpath(".git").exists() and host == "pi-base":
        s = time.time()
        rc, rep, err = run_trivy(["fs", "--scanners", "vuln,secret,misconfig", "--skip-dirs", "**/.git",
                                  *common, str(REPO)], th, IMAGE_TIMEOUT)
        if rc == 0 and rep is not None:
            res["repo"] = dict(summarize_trivy(rep), dauer_s=round(time.time() - s))
        else:
            res["fehler"].append(f"repo: {err}")
    th.stop()
    res.update(dauer_s=round(time.time() - t0), temp_max=th.max, temp_ende=temp(), pausiert_s=round(th.paused_s))
    tmp = TRIVY_OUT.with_suffix(".tmp")
    tmp.write_text(json.dumps(res, ensure_ascii=False))
    tmp.replace(TRIVY_OUT)
    for f in (DATA / "tmp").glob("*"):
        if f.is_file():
            f.unlink(missing_ok=True)
    print(f"fertig: {res['dauer_s']} s, max {th.max} °C, pausiert {round(th.paused_s)} s, Fehler {len(res['fehler'])}")
    return 0


# ---------- quick ----------
def quick(host=None):
    host = host or os.uname().nodename
    t0 = time.time()
    try:
        trivy = json.loads(TRIVY_OUT.read_text())
    except (OSError, ValueError):
        trivy = None
    files, ok = sshd_files()
    rc, ss_out, _ = sh(["ss", "-H", "-tulpn"], timeout=15)
    d = {"host": host, "zeit": int(t0), "temp": temp(), "apt": apt_info(), "neustart": reboot_info(),
         "ports": parse_ss(ss_out) if rc == 0 else [], "ssh": parse_sshd(files, ok), "ssh_log": auth_info(),
         "authorized_keys": ak_info(), "docker": docker_info(), "rechte": perm_issues(secret_files()),
         "tailscale": tailscale_info(), "firewall": firewall_info(), "gruppen": groups(), "trivy": trivy,
         "pakete": packages()}
    d["dauer_s"] = round(time.time() - t0, 1)
    return d


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "quick":
        print(json.dumps(quick(), ensure_ascii=False))
    elif mode == "full":
        sys.exit(full())
    else:
        sys.exit("Aufruf: scan.py quick|full")
