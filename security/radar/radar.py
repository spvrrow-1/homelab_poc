#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""CVE-/Patch-Radar (pi-base, 2× täglich) – nur Standardbibliothek.

  python3 radar.py run            Feeds holen, Inventar bauen, abgleichen, neue Treffer ins Thema security (cron)
  python3 radar.py dry [--job]    dasselbe trocken: nichts senden, nichts als gemeldet merken (--job: höchstens
                                  8 KI-Prüfungen)
  python3 radar.py inventory      Inventar bauen, nach security/radar/inventory.json schreiben und ausgeben
  python3 radar.py status         eine Zeile Stand (Status-Branch)

Quellen (kostenlos, ohne Key): CISA KEV (JSON, letzte 30 Tage), BSI/CERT-Bund WID (RSS, nur [NEU] hoch/kritisch),
NVD API 2.0 (letzte 24 h, ohne Key: 6 s Pause je Seite), GitHub Advisory DB (öffentlich, nur Pakete aus dem Inventar).
Inventar (security/radar/inventory.json, generiert): Pakete + Kernel + Docker-Images beider Pis (security/report/scan.py,
pi-services über ops/admin/agent.sh secscan), Python-Abhängigkeiten aus requirements*.txt im Repo (falls vorhanden).
Abgleich: Produkt-/Stichwort-Vorfilter, Versionsvergleich wo eindeutig, nur unklare Kandidaten an claude-haiku-5-5
(eigenes Budget 2 $/Monat). Ohne Key/Budget: Vorfilter-Treffer mit „ungeprüft“.
Jede Meldung (CVE/WID/GHSA) je Ziel nur einmal (SQLite ~/security-data/radar.db). Nichts wird gepatcht,
niemand außer dem Besitzer angeschrieben. /mode: Radar aus -> kein cron-Lauf; stumm -> Treffer warten, bis stumm endet.
"""
import datetime as dt, email.utils, fcntl, gzip, json, os, re, sqlite3, sys, time
import urllib.error, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "lib"))
import hl  # noqa: E402

DATA = Path(os.environ.get("SECURITY_DATA", Path.home() / "security-data"))
INVENTORY = HERE / "inventory.json"
UA = "homelab-radar/1.0 (privat, 2x taeglich)"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
WID_URL = "https://wid.cert-bund.de/content/public/securityAdvisory/rss"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GHSA_URL = "https://api.github.com/advisories"
KEV_DAYS, GHSA_DAYS, WID_DAYS = 30, 3, 3
NVD_MIN_CVSS = 7.0           # NVD: nur hoch/kritisch (ohne CVSS: nur bei Produkt-Treffer)
NOISY_MIN_CVSS = 9.0         # „laute“ Produkte (Kernel, Chromium, Node.js): nur KEV, BSI kritisch oder CVSS ≥ 9
STRONG_CVSS = 9.0            # „ernst“: KEV, CVSS ≥ 9, BSI kritisch, GitHub critical – nur das wird ohne Versionsbeleg gemeldet
NVD_BACKLOG = 1000           # mehr neue NVD-Einträge in 24 h = Rückstau (NVD arbeitet nach): NVD nur noch, wenn ernst
MODELS = [os.environ.get("RADAR_MODEL", "claude-haiku-5-5"), "claude-haiku-4-5"]
PRICE_IN, PRICE_OUT = 1.0, 5.0   # $ je 1 Mio Tokens (Schätzung Haiku)
BUDGET = float(os.environ.get("RADAR_AI_BUDGET_USD", "2.00"))
NEED = 0.01                      # Reserve je Aufruf
AI_MAX_RUN = 20                  # höchstens so viele KI-Prüfungen je Lauf
SHOW_MAX = 6                     # Sammelnachricht: höchstens so viele Zeilen, Rest „+N weitere: /radar“
LAB_PROJECTS = {"lab"}           # Übungs-Lab: absichtlich verwundbar


# ---------- Katalog: Produktname -> (Produkt-Schlüssel, Regex für Titel/Beschreibung, laut) ----------
# Schlüssel normalisiert (nur a-z0-9); „hersteller:produkt“ prüft beides.
CATALOG = {
    "openssh": ({"openssh", "openbsd:openssh"}, r"\bOpenSSH\b", False),
    "openssl": ({"openssl"}, r"\bOpenSSL\b", False),
    "linux-kernel": ({"linuxkernel", "linux:linux", "linux:kernel", "linux:linuxkernel"}, r"\bLinux[- ][Kk]ernel\b", True),
    "docker": ({"docker", "dockerengine", "moby", "docker:engine", "mobyproject:moby"}, r"\bDocker Engine\b|\bMoby\b", False),
    "containerd": ({"containerd"}, r"\bcontainerd\b", False),
    "runc": ({"runc"}, r"\brunc\b", False),
    "tailscale": ({"tailscale"}, r"\bTailscale\b", False),
    "python": ({"cpython", "python:python", "pythonsoftwarefoundation:python", "pythonsoftwarefoundation:cpython"},
               r"\bCPython\b", False),
    "sudo": ({"sudo"}, r"\bSudo\b", False),
    "systemd": ({"systemd"}, r"\bsystemd\b", False),
    "glibc": ({"glibc", "gnuclibrary", "gnu:glibc"}, r"\bglibc\b|\bGNU C Library\b", False),
    "curl": ({"curl", "libcurl"}, r"\blibcurl\b|^curl\b|\bcurl (before|through|version)", False),
    "git": ({"git", "gitscm:git"}, r"^Git\b|\bGit (before|through|versions?)\b", False),
    "rsync": ({"rsync"}, r"\brsync\b", False),
    "uptime-kuma": ({"uptimekuma", "louislam:uptimekuma"}, r"Uptime[- ]Kuma", False),
    "adguard-home": ({"adguardhome"}, r"AdGuard ?Home", False),
    "node.js": ({"nodejs", "nodejs:node", "nodejs:nodejs"}, r"\bNode\.js\b", True),
}
PKG_MAP = {"openssh-server": "openssh", "openssh-client": "openssh", "openssl": "openssl", "libssl3": "openssl",
           "libssl3t64": "openssl", "python3": "python", "sudo": "sudo", "systemd": "systemd", "libc6": "glibc",
           "curl": "curl", "libcurl4": "curl", "libcurl4t64": "curl", "git": "git", "rsync": "rsync",
           "docker-ce": "docker", "docker.io": "docker", "containerd.io": "containerd", "containerd": "containerd",
           "runc": "runc", "tailscale": "tailscale"}
# Docker-Image (Teilstring im Repo-Namen) -> Katalognamen (erster = Anzeige)
IMAGE_MAP = [("uptime-kuma", ["uptime-kuma", "node.js"]), ("adguardhome", ["adguard-home"])]


def norm(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def vtuple(v):
    """'2.5.0p21' -> (2, 5, 0, 21); None, wenn keine Zahl."""
    n = [int(x) for x in re.findall(r"\d+", str(v or ""))[:4]]
    return tuple(n + [0] * (4 - len(n))) if n else None


def upstream(debver):
    """Debian-Version -> Upstream ('1:9.2p1-2+deb12u5' -> '9.2p1')."""
    v = (debver or "").split(":", 1)[-1]
    return re.split(r"-(?=[^-]*$)", v)[0] if "-" in v else v


def tilde(p):
    return re.sub(r"^/home/[^/]+/", "~/", p or "")


# ---------- Modus (geteilt mit bot.py; Sentinel darf ihn lesen) ----------
MODE_FILE = DATA / "mode.json"


def mode():
    d = {"radar": True, "mute_until": 0}
    try:
        d.update(json.loads(MODE_FILE.read_text()))
    except (OSError, ValueError):
        pass
    return d


def set_mode(**kw):
    d = mode()
    d.update(kw)
    DATA.mkdir(parents=True, exist_ok=True)
    tmp = MODE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(d))
    tmp.replace(MODE_FILE)
    return d


def muted(now=None):
    """Meldungen (Radar u. Ä.) gerade stumm? Einbruchsalarme (Sentinel) sind davon nie betroffen."""
    return float(mode().get("mute_until") or 0) > (now or time.time())


# ---------- Datenbank ----------
SCHEMA = """
create table if not exists hits(adv text, target text, ts int, src text, verdict text, text text,
    sent int default 0, primary key(adv, target));
create table if not exists ai_usage(ts int, usd real);
create table if not exists ai_cache(adv text, target text, ts int, js text, primary key(adv, target));
create table if not exists kv(k text primary key, v text);
"""


def db(path=None):
    path = Path(path or DATA / "radar.db")
    path.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(path, timeout=30, check_same_thread=False)
    c.executescript(SCHEMA)
    if "meta" not in {r[1] for r in c.execute("pragma table_info(hits)")}:
        c.execute("alter table hits add column meta text")     # Sammelnachricht: Rang, Produkt, Fix (JSON)
        c.commit()
    return c


def kv_get(c, k, default=None):
    r = c.execute("select v from kv where k=?", (k,)).fetchone()
    return json.loads(r[0]) if r else default


def kv_set(c, k, v):
    c.execute("insert or replace into kv values(?, ?)", (k, json.dumps(v, ensure_ascii=False)))
    c.commit()


def book(c, usd):
    c.execute("insert into ai_usage values(?, ?)", (int(time.time()), usd)); c.commit()


def month_cost(c):
    start = int(time.mktime(time.strptime(time.strftime("%Y-%m-01"), "%Y-%m-%d")))
    return round(c.execute("select coalesce(sum(usd), 0) from ai_usage where ts >= ?", (start,)).fetchone()[0], 4)


def budget_left(c, need=NEED):
    return month_cost(c) + need <= BUDGET


# ---------- Netz (Tests ersetzen http_get) ----------
def http_get(url, headers=None, timeout=90, tries=3, wait=10, sleep=time.sleep):
    h = {"User-Agent": UA, "Accept-Encoding": "gzip", **(headers or {})}
    last = None
    for i in range(tries):
        try:
            r = urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=timeout)
            data = r.read()
            return gzip.decompress(data) if r.headers.get("Content-Encoding") == "gzip" else data
        except urllib.error.HTTPError as e:
            last = f"HTTP {e.code}"
            if e.code < 500 and e.code != 429:
                break
        except Exception as e:
            last = type(e).__name__
        if i < tries - 1:
            sleep(wait)
    raise RuntimeError(last or "nicht erreichbar")


# ---------- Feeds -> einheitliche Meldungen ----------
def adv(id_, source, title, desc="", sev="", cvss=None, kev=False, products=(), packages=(), url="", cves=(),
        versions=None, files=()):
    return {"id": id_, "source": source, "title": (title or "")[:200], "desc": (desc or "")[:1500], "sev": sev,
            "cvss": cvss, "kev": kev, "products": list(products), "packages": list(packages), "url": url,
            "cves": list(cves) or ([id_] if id_.startswith("CVE-") else []), "versions": versions or {},
            "files": list(files)}


def parse_kev(raw, today=None, days=KEV_DAYS):
    d = json.loads(raw)
    since = ((today or dt.date.today()) - dt.timedelta(days=days)).isoformat()
    out = []
    for v in d.get("vulnerabilities") or []:
        if (v.get("dateAdded") or "") < since:
            continue
        out.append(adv(v["cveID"], "KEV", f"{v.get('vendorProject')} {v.get('product')}: {v.get('vulnerabilityName')}",
                       v.get("shortDescription", ""), "kev", kev=True,
                       products=[(v.get("vendorProject", ""), v.get("product", ""))],
                       url=f"https://nvd.nist.gov/vuln/detail/{v['cveID']}"))
    return out


WID_TITLE = re.compile(r"^\[NEU\]\s*(?:\[UNGEPATCHT\]\s*)?\[(?P<sev>[a-z]+)\]\s*(?P<prod>[^:]+):\s*(?P<rest>.*)$")


def parse_wid(raw, now=None, days=WID_DAYS):
    """Nur neue Meldungen ([NEU]) der Stufen hoch/kritisch; Updates alter Meldungen sind Rauschen."""
    root = ET.fromstring(raw)
    since = (now or time.time()) - days * 86400
    out = []
    for it in root.iter("item"):
        title = (it.findtext("title") or "").strip()
        m = WID_TITLE.match(title)
        if not m or m["sev"] not in ("hoch", "kritisch"):
            continue
        try:
            ts = email.utils.parsedate_to_datetime(it.findtext("pubDate") or "").timestamp()
        except (TypeError, ValueError):
            ts = None
        if ts is not None and ts < since:
            continue
        link = (it.findtext("link") or "").strip()
        wid = (re.search(r"WID-SEC-\d{4}-\d+", link) or re.search(r"WID-SEC-\d{4}-\d+", title))
        id_ = wid.group(0) if wid else "WID-" + norm(title)[:40]
        out.append(adv(id_, "BSI", f"{m['prod'].strip()}: {m['rest'].strip()}", it.findtext("description") or "",
                       m["sev"], products=[("", m["prod"].strip())], url=link))
    return out


def _cvss(metrics):
    best = None
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for m in (metrics or {}).get(k) or []:
            s = (m.get("cvssData") or {}).get("baseScore")
            if isinstance(s, (int, float)):
                best = s if best is None else max(best, s)
        if best is not None:
            return best
    return best


def parse_nvd(raw):
    d = json.loads(raw)
    out = []
    for v in d.get("vulnerabilities") or []:
        c = v.get("cve") or {}
        if c.get("vulnStatus") == "Rejected":
            continue
        desc = next((x["value"] for x in c.get("descriptions") or [] if x.get("lang") == "en"), "")
        prods, vers, files = [], {}, []
        for a in c.get("affected") or []:
            for ad in a.get("affectedData") or [a]:
                p = (ad.get("vendor", ""), ad.get("product", ""))
                files += [f for f in ad.get("programFiles") or [] if f not in files]
                if p[1]:
                    prods.append(p)
                    # mehrere Blöcke je Produkt (Kernel: git-Commits + semver) zusammenführen; git-Hashes taugen nicht
                    v = vers.setdefault(norm(p[1]), {"versions": [], "default": "unknown"})
                    v["versions"] += [e for e in ad.get("versions") or [] if e.get("versionType") != "git"]
                    if ad.get("defaultStatus") and (v["default"] == "unknown" or ad["defaultStatus"] == "affected"):
                        v["default"] = ad["defaultStatus"]
        for conf in c.get("configurations") or []:
            for node in conf.get("nodes") or []:
                for m in node.get("cpeMatch") or []:
                    parts = (m.get("criteria") or "").split(":")
                    if len(parts) > 5 and m.get("vulnerable", True):
                        prods.append((parts[3], parts[4]))
        out.append(adv(c.get("id", "?"), "NVD", desc[:140], desc, "", _cvss(c.get("metrics")), products=prods,
                       url=f"https://nvd.nist.gov/vuln/detail/{c.get('id')}", versions=vers, files=files[:20]))
    return out, d.get("totalResults", 0)


def parse_ghsa(raw):
    out = []
    for a in json.loads(raw) or []:
        pk = []
        for v in a.get("vulnerabilities") or []:
            p = v.get("package") or {}
            fix = v.get("first_patched_version")
            fix = fix.get("identifier") if isinstance(fix, dict) else fix
            pk.append((p.get("ecosystem", ""), (p.get("name") or "").lower(), v.get("vulnerable_version_range") or "",
                       fix or ""))
        score = (a.get("cvss") or {}).get("score") or \
            ((a.get("cvss_severities") or {}).get("cvss_v3") or {}).get("score")
        id_ = a.get("cve_id") or a.get("ghsa_id") or "?"
        out.append(adv(id_, "GitHub", a.get("summary", ""), a.get("description", "")[:1500],
                       a.get("severity", ""), score or None, packages=pk,
                       url=a.get("html_url") or f"https://github.com/advisories/{a.get('ghsa_id')}",
                       cves=[a["cve_id"]] if a.get("cve_id") else []))
    return out


def fetch_all(inv, now=None, get=None, sleep=time.sleep):
    """-> (meldungen, quellen-status {name: {ok, n, err}})"""
    get = get or http_get
    now = now or time.time()
    advs, st = [], {}

    def run(name, fn):
        try:
            got = fn()
            advs.extend(got)
            st[name] = {"ok": True, "n": len(got)}
        except Exception as e:
            st[name] = {"ok": False, "n": 0, "err": f"{type(e).__name__}: {str(e)[:80]}"}

    run("KEV", lambda: parse_kev(get(KEV_URL), dt.date.fromtimestamp(now)))
    run("BSI", lambda: parse_wid(get(WID_URL), now))

    def nvd():
        end = dt.datetime.fromtimestamp(now, dt.timezone.utc)
        start = end - dt.timedelta(hours=24)
        f = lambda t: t.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        got, idx, total = [], 0, None
        while total is None or idx < total:
            q = urllib.parse.urlencode({"pubStartDate": f(start), "pubEndDate": f(end), "resultsPerPage": 2000,
                                        "startIndex": idx})
            items, total = parse_nvd(get(f"{NVD_URL}?{q}", timeout=120))
            got += items
            idx += 2000
            if idx < total:
                sleep(6)   # ohne API-Key: max. 5 Anfragen je 30 s
            if idx >= 10000:
                break
        return got
    run("NVD", nvd)

    def ghsa():
        got = []
        since = (dt.date.fromtimestamp(now) - dt.timedelta(days=GHSA_DAYS)).isoformat()
        for eco in ("pip", "npm"):
            names = sorted({i["pkg"] for i in inv.get("items", []) if i.get("eco") == eco and i.get("pkg")})
            if not names:
                continue
            q = urllib.parse.urlencode({"ecosystem": eco, "affects": ",".join(names[:100]), "published": f">={since}",
                                        "per_page": 100, "type": "reviewed"})
            got += parse_ghsa(get(f"{GHSA_URL}?{q}", headers={"Accept": "application/vnd.github+json",
                                                               "X-GitHub-Api-Version": "2022-11-28"}))
        return got
    run("GitHub", ghsa)
    return advs, st


# ---------- Inventar ----------
def item(target, kind, name, names=None, version=None, **kw):
    return {"target": target, "kind": kind, "name": name, "names": names or [name], "version": version or None, **kw}


def host_items(host, d):
    """secreport-Rohdaten eines Pis (scan.quick bzw. Teile davon) -> Inventar-Einträge."""
    out = []
    if not d or d.get("error"):
        return out
    up = {}
    for a in ((d.get("apt") or {}).get("security") or []):
        up[a.get("pkg")] = a.get("neu")
    for p in (d.get("apt") or {}).get("other") or []:
        up.setdefault(p, "?")
    pk = d.get("pakete") or {}
    for pkg, ver in sorted((pk.get("dpkg") or {}).items()):
        name = PKG_MAP.get(pkg)
        if name:
            out.append(item(host, "apt", name, version=upstream(ver), pkg=pkg, raw=ver, upgrade=up.get(pkg)))
    if pk.get("kernel"):
        kup = [p for p in up if re.match(r"(linux-image|raspberrypi-kernel|linux-headers)", p or "")]
        km = pk.get("kmod") or {}
        out.append(item(host, "kernel", "linux-kernel", version=pk["kernel"], upgrade=", ".join(kup) or None,
                        inaktiv=km.get("inaktiv") if "inaktiv" in km else None))
    trivy = (d.get("trivy") or {}).get("images") or {}
    seen = set()
    for c in (d.get("docker") or {}).get("containers") or []:
        if c.get("compose_project") in LAB_PROJECTS:
            continue
        img = c.get("image", "")
        if not img or img in seen:
            continue
        seen.add(img)
        repo, _, tag = img.rpartition(":") if ":" in img.split("/")[-1] else (img, "", "")
        names = next((n for k, n in IMAGE_MAP if k in repo.lower()), None)
        if names is None:
            continue   # selbst gebaute Images laufen über die Python-Abhängigkeiten
        ver = c.get("version") or (tag if re.match(r"^v?\d+(\.\d+)+", tag or "") else None)
        out.append(item(host, "image", names[0], names, version=ver, image=img, pinned=bool(re.match(r"^v?\d+\.\d+", tag or "")),
                        compose=tilde(c.get("compose_file", "")), service=c.get("compose_service", ""),
                        os=(trivy.get(img) or {}).get("os", "")))
    return out


REQ_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*(==|>=|~=)?\s*([0-9][^\s;,#]*)?")


def pip_items(repo=ROOT):
    """requirements*.txt im Repo (ohne Lab)."""
    out = []
    for f in sorted(Path(repo).glob("*/requirements*.txt")):
        if f.parent.name == "lab":
            continue
        host = "pi-base"
        for line in f.read_text(errors="replace").splitlines():
            m = REQ_RE.match(line)
            if not m or line.strip().startswith(("#", "-")):
                continue
            name = re.sub(r"[-_.]+", "-", m.group(1).lower())
            out.append(item(host, "pip", name, version=m.group(3) if m.group(2) == "==" else None, eco="pip", pkg=name,
                            projekt=f.parent.name))
    return out


def local_host_data():
    sys.path.insert(0, str(ROOT / "security" / "report"))
    import scan
    try:
        trivy = json.loads(scan.TRIVY_OUT.read_text())
    except (OSError, ValueError):
        trivy = None
    return {"pakete": scan.packages(), "docker": scan.docker_info(), "apt": scan.apt_info(), "trivy": trivy}


def remote_host_data(host="pi-services"):
    sys.path.insert(0, str(ROOT / "security" / "report"))
    import report
    return report.remote(host)


def build_inventory(now=None, local=None, remote=None):
    now = int(now or time.time())
    errs = []
    hosts = {}
    for h, fn in (("pi-base", local or local_host_data), ("pi-services", remote or remote_host_data)):
        try:
            hosts[h] = fn()
        except Exception as e:
            hosts[h] = {"error": f"{type(e).__name__}: {str(e)[:80]}"}
        if (hosts[h] or {}).get("error"):
            errs.append(f"{h}: {hosts[h]['error']}"[:120])
        elif not (hosts[h] or {}).get("pakete"):
            errs.append(f"{h}: keine Paketliste (secreport veraltet?)")
    items = []
    for h, d in hosts.items():
        items += host_items(h, d)
    items += pip_items()
    for i, it in enumerate(items):
        it["id"] = i
    return {"erstellt": now, "items": items, "fehler": errs}


def load_inventory(path=None):
    try:
        return json.loads(Path(path or INVENTORY).read_text())
    except (OSError, ValueError):
        return {}


def save_inventory(inv, path=None):
    p = Path(path or INVENTORY)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(inv, ensure_ascii=False, indent=1))
    tmp.replace(p)


# ---------- Abgleich ----------
def _rx(name):
    return CATALOG[name][1] if name in CATALOG else None


def _keys(it):
    ks = set()
    for n in it["names"]:
        if n in CATALOG:
            ks |= CATALOG[n][0]
    if it.get("pkg"):
        ks.add(norm(it["pkg"]))
    return ks


def _noisy(it):
    return all(CATALOG.get(n, (0, 0, False))[2] for n in it["names"])


def product_hit(a, it):
    """Produkt-Treffer -> Name des Produkts in der Meldung oder None."""
    ks = _keys(it)
    for vendor, prod in a["products"]:
        p, vp = norm(prod), f"{norm(vendor)}:{norm(prod)}"
        if p and (p in ks or vp in ks):
            return prod
    return None


def text_hit(a, it):
    """Stichwort-Treffer: BSI im Produktteil des Titels, KEV im Titel, NVD in der Beschreibung (nur ohne Produktdaten)."""
    if a["source"] == "BSI":
        hay = a["products"][0][1] if a["products"] else a["title"]
    elif a["source"] == "KEV":
        hay = a["title"]
    elif a["source"] == "NVD" and not a["products"]:
        hay = a["desc"]
    else:
        return None
    for n in it["names"]:
        rx = _rx(n)
        if rx and hay and re.search(rx, hay):
            return n
    return None


def range_ok(version, rng):
    """GitHub-Bereich ('>= 1.0, < 1.2.3') -> True/False, None wenn nicht prüfbar."""
    v = vtuple(version)
    if v is None or not rng:
        return None
    for part in rng.split(","):
        m = re.match(r"\s*(>=|<=|>|<|=)\s*(\S+)", part)
        w = vtuple(m.group(2)) if m else None
        if w is None:
            return None
        op = m.group(1)
        if not {">=": v >= w, "<=": v <= w, ">": v > w, "<": v < w, "=": v == w}[op]:
            return False
    return True


_INF = 10 ** 9


def _bound(s, upper=False):
    """Versionsgrenze -> Tupel; '6.18.*' -> (6, 18, ∞, ∞), '*' -> ∞ (obere) bzw. 0 (untere)."""
    s = str(s if s is not None else "").strip()
    if s in ("", "*", "0"):
        return (_INF,) * 4 if upper and s == "*" else (0, 0, 0, 0)
    if s.endswith(".*"):
        n = re.findall(r"\d+", s[:-2])[:4]
        return tuple(int(x) for x in n) + (_INF,) * (4 - len(n)) if n else None
    return vtuple(s)


def _in_range(v, e):
    """Liegt v im Eintrag (version … lessThan/lessThanOrEqual, sonst genau version)? None = nicht lesbar."""
    lo = _bound(e.get("version"))
    if e.get("lessThan") or e.get("lessThanOrEqual"):
        hi = _bound(e.get("lessThan") or e.get("lessThanOrEqual"), upper=True)
        if lo is None or hi is None:
            return None
        return lo <= v and (v < hi if e.get("lessThan") else v <= hi)
    return None if lo is None else lo == v


def nvd_versions_ok(version, info):
    """NVD/CNA-Versionsangaben -> True (betroffen), False (sicher nicht), None (unklar).
    Kernel-CNA-Stil: defaultStatus affected + Liste der reparierten Zweige (unaffected 6.18.65 … 6.18.*)."""
    v = vtuple(version)
    entries = [e for e in (info or {}).get("versions") or [] if e.get("versionType") != "git"]
    if v is None or not entries:
        return None
    for e in entries:
        if e.get("status") == "unaffected" and _in_range(v, e):
            return False
    for e in entries:
        if e.get("status") != "affected":
            continue
        r = _in_range(v, e)
        if r is None:
            return None
        if r:
            return True
    if info.get("default") == "affected":
        return True if any(e.get("status") == "unaffected" for e in entries) else None
    return False


def plain_version(it):
    """Vergleichbare Version: Kernel '6.18.60+rpt-rpi-v8' -> '6.18.60'."""
    v = it.get("version")
    if it.get("kind") == "kernel" and v:
        m = re.match(r"\d+(\.\d+)*", v)
        return m.group(0) if m else None
    return v


def kernel_idle(a, it):
    """Kernel-Lücke nur in Modulen, die auf dem Pi weder geladen noch eingebaut sind?"""
    if it.get("kind") != "kernel" or not a.get("files") or it.get("inaktiv") is None:
        return False
    idle = set(it["inaktiv"])
    return all(f.rsplit("/", 1)[0] in idle for f in a["files"])


def strong(a):
    """Ernst genug, um auch ohne Versionsbeleg gemeldet zu werden."""
    return bool(a["kev"]) or (a["cvss"] or 0) >= STRONG_CVSS or (a["source"] == "BSI" and a["sev"] == "kritisch") \
        or (a["source"] == "GitHub" and a["sev"] == "critical")


def severe(a, it):
    """Schwelle je Quelle; „laute“ Produkte nur bei sehr ernsten Meldungen."""
    if a["kev"]:
        return True
    if a["source"] == "BSI":
        return a["sev"] == "kritisch" or (a["sev"] == "hoch" and not _noisy(it))
    if _noisy(it):
        return (a["cvss"] or 0) >= NOISY_MIN_CVSS
    if a["source"] == "GitHub":
        return a["sev"] in ("high", "critical") or (a["cvss"] or 0) >= NVD_MIN_CVSS
    return a["cvss"] is None or a["cvss"] >= NVD_MIN_CVSS


def match(advs, inv):
    """-> Kandidaten [{adv, target, items:[{item, decided, fix_version, why}]}] je (Meldung, Ziel)."""
    groups = {}
    for a in advs:
        for it in inv.get("items", []):
            decided, fixv, why = None, "", ""
            if a["packages"]:
                if not it.get("eco"):
                    continue
                p = next((p for p in a["packages"] if norm(p[0]) == norm(it["eco"]) and p[1] == it.get("pkg")), None)
                if not p:
                    continue
                decided, fixv, why = range_ok(it.get("version"), p[2]), p[3], p[1]
                if decided is False:
                    continue
                if decided is None and not severe(a, it):
                    continue
            else:
                prod = product_hit(a, it)
                why = prod or text_hit(a, it)
                if not why or not severe(a, it):
                    continue
                if not prod and not strong(a):
                    continue        # nur Namensähnlichkeit im Text: nur bei KEV / CVSS ≥ 9 / BSI kritisch
                if it["kind"] != "apt" and prod:   # Debian-Pakete: Backports, Version sagt nichts
                    decided = nvd_versions_ok(plain_version(it), a["versions"].get(norm(prod)))
                    if decided is False:
                        continue
                if not a["kev"] and kernel_idle(a, it):
                    continue        # z. B. nvmet-rdma, ceph, dlm: auf dem Pi nicht geladen
            key = (a["id"], a["source"], it["target"])
            g = groups.setdefault(key, {"adv": a, "target": it["target"], "items": []})
            g["items"].append({"item": it, "decided": decided, "fix_version": fixv, "why": why})
    return list(groups.values())


def merge_same_cve(cands):
    """Gleiche CVE aus mehreren Quellen (KEV + NVD + GitHub) -> eine Meldung, KEV bevorzugt."""
    best = {}
    rank = {"KEV": 0, "GitHub": 1, "NVD": 2, "BSI": 3}
    for c in cands:
        k = (c["adv"]["id"], c["target"])
        if k not in best or rank.get(c["adv"]["source"], 9) < rank.get(best[k]["adv"]["source"], 9):
            best[k] = c
    return list(best.values())


# ---------- KI-Prüfung (nur unklare Kandidaten) ----------
RULES = """Du prüfst für den Besitzer eines Homelabs (zwei Raspberry Pis), ob eine
Sicherheitsmeldung seine Systeme betrifft. Regeln (strikt):
1. Nutze NUR die Daten unten. Erfinde keine Versionen, Befehle, Produkte oder CVE-Nummern.
2. Antworte NUR mit JSON: {"ziele":[{"i":<Nr>,"betroffen":"ja"|"nein"|"unklar","grund":"<max. 120 Zeichen, deutsch>"}]}
3. "ja": Produkt und (soweit erkennbar) Plattform/Version passen. "nein": anderes Produkt, nur andere Plattform
   (Windows, macOS, Android …), nur Plugins/Erweiterungen, die nicht im Inventar stehen, oder Version eindeutig nicht
   betroffen. "unklar": Version unbekannt oder Angaben reichen nicht.
4. Debian-Pakete: Debian behebt Lücken oft ohne neue Upstream-Version – die Version allein ist kein Ausschluss.
"""


def ai_prompt(a, items):
    meldung = {"id": a["id"], "quelle": a["source"], "titel": a["title"], "beschreibung": a["desc"][:1200],
               "schwere": a["sev"] or a["cvss"], "produkte": [f"{v} {p}".strip() for v, p in a["products"]][:6],
               "pakete": [f"{e} {n} {r}" for e, n, r, _ in a["packages"]][:6]}
    ziele = []
    for i, x in enumerate(items):
        it = x["item"]
        ctx = {"apt": "Debian-Paket auf Raspberry Pi (arm64), nur LAN/Tailscale",
               "kernel": "Raspberry-Pi-Kernel (arm64)", "image": "Docker-Container auf Raspberry Pi, nur LAN/Tailscale",
               "pip": "Python-Paket im Bot-Container"}
        ziele.append({"i": i, "ziel": it["target"], "produkt": it["name"],
                      "version": it.get("version") or "unbekannt", "art": ctx.get(it["kind"], it["kind"]),
                      **({"os": it["os"]} if it.get("os") else {})})
    return RULES + "\nMeldung: " + json.dumps(meldung, ensure_ascii=False) + "\nZiele: " + json.dumps(ziele, ensure_ascii=False)


def ai_request(prompt, key, model):
    req = urllib.request.Request(
        "https://api.anthropic.com/v1/messages",
        data=json.dumps({"model": model, "max_tokens": 800, "messages": [{"role": "user", "content": prompt}]}).encode(),
        headers={"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=60))


def ai_cost(resp):
    u = resp.get("usage", {})
    return u.get("input_tokens", 0) / 1e6 * PRICE_IN + u.get("output_tokens", 0) / 1e6 * PRICE_OUT


def parse_verdicts(text, n):
    m = re.search(r"\{.*\}", text or "", re.S)
    try:
        d = json.loads(m.group(0)) if m else None
    except ValueError:
        d = None
    out = {}
    for z in (d or {}).get("ziele") or []:
        i, b = z.get("i"), z.get("betroffen")
        if isinstance(i, int) and 0 <= i < n and b in ("ja", "nein", "unklar"):
            out[i] = {"betroffen": b, "grund": re.sub(r"\s+", " ", str(z.get("grund") or ""))[:140]}
    return out


def ai_check(c, cand, key, req=None):
    """-> {index: verdict} oder None (kein Key/Budget/Fehler). Ergebnis wird gecacht (auch für dry-Läufe)."""
    a, items = cand["adv"], cand["items"]
    r = c.execute("select js from ai_cache where adv=? and target=?", (a["id"], cand["target"])).fetchone()
    if r:
        return {int(k): v for k, v in json.loads(r[0]).items()}
    if not key or not budget_left(c):
        return None
    prompt = ai_prompt(a, items)
    for model in MODELS:
        try:
            resp = (req or ai_request)(prompt, key, model)
        except urllib.error.HTTPError as e:
            print("KI", model, "HTTP", e.code, flush=True)
            if e.code in (400, 404):
                continue
            return None
        except Exception as e:
            print("KI", model, type(e).__name__, flush=True)
            return None
        book(c, ai_cost(resp))
        text = "".join(b.get("text", "") for b in resp.get("content", []) if b.get("type") == "text")
        v = parse_verdicts(text, len(items))
        if not v:
            return None
        c.execute("insert or replace into ai_cache values(?,?,?,?)", (a["id"], cand["target"], int(time.time()),
                                                                     json.dumps(v, ensure_ascii=False)))
        c.commit()
        return v
    return None


def api_key():
    hl.load_env("ai.env")
    return os.environ.get("ANTHROPIC_API_KEY")


# ---------- Meldungstext ----------
def fix_text(items, a):
    parts = []
    apt = [x["item"] for x in items if x["item"]["kind"] == "apt"]
    if apt:
        up = sorted({i["pkg"] for i in apt if i.get("upgrade")})
        parts.append(f"sudo apt update && sudo apt install --only-upgrade {' '.join(up)}" if up
                     else "noch kein Debian-Update (Tracker prüfen)")
    for x in items:
        it, fv = x["item"], x["fix_version"]
        if it["kind"] == "kernel":
            parts.append("sudo apt update && sudo apt full-upgrade && sudo reboot" if it.get("upgrade")
                         else "noch kein Kernel-Update (Tracker prüfen)")
        elif it["kind"] == "image":
            f, s = it.get("compose") or "", it.get("service") or ""
            dc = f"docker compose -f {f}" if f else "docker compose"
            parts.append(f"Image-Tag in {f or 'compose-Datei'} anheben, dann {dc} up -d {s}".strip() if it.get("pinned")
                         else f"{dc} pull {s} && {dc} up -d {s}".replace("  ", " ").strip())
        elif it["kind"] == "pip":
            parts.append(f"{it['pkg']} ≥ {fv}: Image neu bauen (docker compose build --pull)" if fv
                         else f"{it['pkg']}: Version im Container prüfen, Image neu bauen (docker compose build --pull)")
    out = []
    for p in parts:
        if p not in out:
            out.append(p)
    return " · ".join(out) or "Update einspielen (siehe Link)"


def label(a):
    if a["kev"]:
        return "KEV"
    if a["source"] == "BSI":
        return f"BSI {a['sev']}"
    s = f" {a['cvss']:.1f}".replace(".", ",") if isinstance(a["cvss"], (int, float)) else ""
    return f"{a['source']}{s}"


def what(items):
    seen = []
    for x in items:
        it = x["item"]
        s = f"{it['name']} {it['version']}" if it.get("version") else it["name"]
        if x.get("why") and norm(x["why"]) not in {norm(n) for n in it["names"][:1]} | {norm(it.get("pkg") or "")} \
                and len(it["names"]) > 1:
            s += f" ({x['why']})"   # Bestandteil eines Images, z. B. uptime-kuma (Node.js)
        if s not in seen:
            seen.append(s)
    return ", ".join(seen)


def message(cand, verdicts=None, checked=True):
    a, items, t = cand["adv"], cand["items"], cand["target"]
    head = f"🛰 {a['id']} ({label(a)}) betrifft {t}: {what(items)} → Fix: {fix_text(items, a)}"
    lines = [head, a["title"][:160]]
    reasons = [v.get("grund") for v in (verdicts or {}).values() if v.get("betroffen") != "nein" and v.get("grund")]
    if reasons:
        lines.append("🤖 " + reasons[0])
    elif not checked:
        lines.append("⚠️ ungeprüft (Vorfilter, keine KI-Prüfung)")
    elif any(x["decided"] for x in items):
        lines.append("Version laut Meldung betroffen")
    links = [a["url"]] if a["url"] else []
    if any(x["item"]["kind"] in ("apt", "kernel") for x in items) and a["cves"]:
        links.append(f"https://security-tracker.debian.org/tracker/{a['cves'][0]}")
    if links:
        lines.append("🔗 " + " · ".join(links))
    return "\n".join(lines)


# ---------- Bewertung: melden / leise / weg ----------
def decide(cand, verdicts=None, backlog=False):
    """-> (stufe, items, verdicts) mit stufe 'melden' | 'leise' | 'weg'.
    melden: Version laut Meldung betroffen, KI „ja“ oder ernst (KEV / CVSS ≥ 9 / BSI kritisch).
    leise:  Produkt passt, Version unklar – nur in /radar, keine Nachricht. Im NVD-Rückstau: NVD nur, wenn ernst.
    weg:    KI sagt für alle Ziele „nein“."""
    a, st = cand["adv"], strong(cand["adv"])
    loud, quiet = [], []
    for i, x in enumerate(cand["items"]):
        b = ((verdicts or {}).get(i) or {}).get("betroffen")
        if b == "nein":
            continue
        ok = x["decided"] is True or b == "ja" or st
        if ok and backlog and a["source"] == "NVD" and not st:
            ok = False
        (loud if ok else quiet).append((i, x))
    keep = loud or quiet
    if not keep:
        return "weg", [], {}
    vm = {j: verdicts[i] for j, (i, _) in enumerate(keep) if verdicts and i in verdicts}
    return ("melden" if loud else "leise"), [x for _, x in keep], vm


def prio(a, items):
    """Rang für die Sammelnachricht (kleiner = wichtiger)."""
    r = 0 if a["kev"] else 1 if strong(a) and (a["cvss"] or 0) < STRONG_CVSS else 2 if strong(a) else \
        3 if any(x["decided"] for x in items) else 4
    return r * 100 - int((a["cvss"] or 0) * 10)


def nvd_backlog(st):
    n = (st or {}).get("NVD") or {}
    return bool(n.get("ok")) and n.get("n", 0) > NVD_BACKLOG


def meta(cand, checked=True):
    a, items = cand["adv"], cand["items"]
    return {"label": label(a) + ("" if checked else ", ungeprüft"), "prio": prio(a, items), "what": what(items),
            "fix": fix_text(items, a), "target": cand["target"]}


def digest(rows, limit=SHOW_MAX):
    """Offene Treffer [(adv, target, text, meta_json)] -> EINE Nachricht. Gleiches Produkt + gleicher Fix auf
    mehreren Zielen/CVEs = eine Zeile; wichtigste zuerst, höchstens `limit` Zeilen, Rest „+N weitere: /radar“."""
    if len(rows) == 1:
        return rows[0][2]
    groups = {}
    for a, t, text, mj in rows:
        try:
            m = json.loads(mj) if mj else None
        except ValueError:
            m = None
        m = m or {"label": "", "prio": 999, "what": (text or a).splitlines()[0][2:120], "fix": "", "target": t}
        g = groups.setdefault((m["what"], m["fix"]), {"ids": [], "targets": [], "prio": m["prio"], "label": m["label"],
                                                       "what": m["what"], "fix": m["fix"]})
        if a not in g["ids"]:
            g["ids"].append(a)
        if m["target"] not in g["targets"]:
            g["targets"].append(m["target"])
        if m["prio"] < g["prio"]:
            g["prio"], g["label"] = m["prio"], m["label"]
            g["ids"].remove(a); g["ids"].insert(0, a)
    gs = sorted(groups.values(), key=lambda g: g["prio"])
    n_adv = len({a for a, *_ in rows})
    tg = {r[1] for r in rows}
    lines = [f"🛰 Radar: {n_adv} neue Treffer" + (f" auf {len(tg)} Zielen" if len(tg) > 1 else "")]
    for g in gs[:limit]:
        more = f" +{len(g['ids']) - 1} weitere" if len(g["ids"]) > 1 else ""
        lab = f" ({g['label']})" if g["label"] else ""
        fix = f" → {g['fix']}" if g["fix"] else ""
        lines.append(f"• {', '.join(g['targets'])}: {g['what']} – {g['ids'][0]}{lab}{more}{fix}"[:300])
    rest = sum(len(g["ids"]) for g in gs[limit:])
    if rest:
        lines.append(f"+{rest} weitere: /radar")
    return "\n".join(lines)


# ---------- Senden ----------
def sender():
    for b in ("security", "admin"):
        t = hl.bot_token(b)
        if t:
            return t, b
    return None, None


def tg_send(text):
    tok, who = sender()
    kw = hl.target_kw("security")
    if not (tok and kw.get("chat_id")):
        print("[kein Token/Ziel]\n" + text, flush=True)
        return False
    try:
        r = hl.api(tok, "sendMessage", text=text[:4000], disable_web_page_preview="true", **kw)
    except Exception as e:
        print("telegram", type(e).__name__, flush=True)
        return False
    try:
        import tgcmd
        tgcmd.MsgLog(who).remember(((r or {}).get("result") or {}).get("message_id"), kw["chat_id"])
    except Exception as e:
        print("MsgLog", e, flush=True)
    return bool((r or {}).get("ok"))


def deliver_pending(c, send=None, now=None, limit=SHOW_MAX):
    """Alle offenen Treffer als EINE Nachricht senden (nicht, solange stumm). Claim per sent=2 verhindert
    Doppelversand (cron + Bot). -> Anzahl zugestellter Treffer."""
    if muted(now):
        return 0
    send = send or tg_send
    rows = c.execute("select adv, target, text, meta from hits where sent=0 order by ts").fetchall()
    mine = []
    for a, t, text, m in rows:
        cur = c.execute("update hits set sent=2 where adv=? and target=? and sent=0", (a, t))
        if cur.rowcount == 1:
            mine.append((a, t, text, m))
    c.commit()
    if not mine:
        return 0
    ok = send(digest(mine, limit))
    c.executemany("update hits set sent=? where adv=? and target=?", [(1 if ok else 0, a, t) for a, t, _, _ in mine])
    c.commit()
    return len(mine) if ok else 0


# ---------- Lauf ----------
def locked():
    DATA.mkdir(parents=True, exist_ok=True)
    f = open(DATA / "radar.lock", "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return f
    except OSError:
        f.close()
        return None


def run(dry=False, manual=False, job=False, now=None, inv=None, fetch=None, key=None, req=None, send=None, conn=None,
        out=print, fresh=False):
    """Ein Radar-Lauf. -> Zusammenfassung (dict). fresh (nur dry): bekannte Treffer nicht abziehen (Nachbau)."""
    now = now or time.time()
    lock = locked()
    if not lock:
        return {"skip": "läuft schon"}
    try:
        c = conn or db()
        if not (dry or manual) and not mode()["radar"]:
            return {"skip": "Radar aus (/mode)"}
        t0 = time.time()
        if inv is None:
            inv = build_inventory(now)
            save_inventory(inv)
        advs, st = (fetch or fetch_all)(inv, now)
        backlog = nvd_backlog(st)
        cands = merge_same_cve(match(advs, inv))
        known = set() if (dry and fresh) else {(a, t) for a, t in c.execute("select adv, target from hits")}
        new = [x for x in cands if (x["adv"]["id"], x["target"]) not in known]
        key = api_key() if key is None else key
        cost0, ai_n, hits, rows, dropped, quiet = month_cost(c), 0, [], [], 0, 0

        def store(cand, verdict, text, sent, m=None):
            if not dry:
                c.execute("insert or ignore into hits(adv, target, ts, src, verdict, text, sent, meta) "
                          "values(?,?,?,?,?,?,?,?)", (cand["adv"]["id"], cand["target"], int(now), cand["adv"]["source"],
                                                       verdict, text, sent, json.dumps(m, ensure_ascii=False) if m else None))
                c.commit()

        for cand in new:
            a = cand["adv"]
            undecided = [x for x in cand["items"] if x["decided"] is None]
            verdicts, checked = None, True
            # KI nur, wenn sie das Ergebnis ändern kann (im Rückstau bleibt nicht-ernstes NVD ohnehin leise)
            if undecided and not (backlog and a["source"] == "NVD" and not strong(a)):
                if ai_n < (8 if job else AI_MAX_RUN):
                    cached = c.execute("select 1 from ai_cache where adv=? and target=?", (a["id"], cand["target"])).fetchone()
                    verdicts = ai_check(c, cand, key, req)
                    ai_n += not cached and verdicts is not None
            if undecided and verdicts is None:
                checked = False
            level, items, vm = decide(cand, verdicts, backlog)
            if level == "weg":
                dropped += 1
                store(cand, "nein", "", -1)
                continue
            cand = dict(cand, items=items)
            text = message(cand, vm, checked)
            if level == "leise":
                quiet += 1
                store(cand, "leise", text, -2)
                continue
            m = meta(cand, checked=checked)
            hits.append(text)
            rows.append((a["id"], cand["target"], text, json.dumps(m, ensure_ascii=False)))
            store(cand, "ja" if checked else "ungeprüft", text, 0, m)
        sent = 0 if dry else deliver_pending(c, send, now)
        res = {"quellen": st, "meldungen": len(advs), "inventar": len(inv.get("items", [])),
               "inventar_fehler": inv.get("fehler", []), "kandidaten": len(cands), "neu": len(new),
               "treffer": hits, "leise": quiet, "rueckstau": backlog, "nachricht": digest(rows) if rows else "",
               "verworfen_ki": dropped, "ki_aufrufe": ai_n,
               "ki_kosten": round(month_cost(c) - cost0, 4), "ki_monat": month_cost(c), "gesendet": sent,
               "dauer_s": round(time.time() - t0)}
        if not dry:
            kv_set(c, "last_run", {"ts": int(now), "quellen": st, "neu": len(hits), "leise": quiet, "rueckstau": backlog,
                                   "inventar": res["inventar"], "fehler": inv.get("fehler", [])})
        return res
    finally:
        lock.close()


def summary_line(res):
    if res.get("skip"):
        return f"🛰 Radar: {res['skip']}"
    q = " · ".join(f"{k} {'✅ ' + str(v['n']) if v['ok'] else '❌'}" for k, v in res["quellen"].items())
    return (f"🛰 Radar: {len(res['treffer'])} neue Treffer" + (f" · {res['leise']} leise" if res.get("leise") else "")
            + (" · NVD-Rückstau" if res.get("rueckstau") else "") + f" · {q} · Inventar {res['inventar']}"
            + (f" · KI {res['ki_aufrufe']}× {res['ki_kosten']:.3f} $" if res["ki_aufrufe"] else ""))


# ---------- Anzeige für bot.py / Status ----------
def fmt_ts(ts):
    return time.strftime("%d.%m. %H:%M", time.localtime(ts)) if ts else "nie"


def recent_hits(c, days=30, limit=8):
    since = int(time.time()) - days * 86400
    return c.execute("select adv, target, ts, verdict, sent from hits where ts>=? and sent>=0 order by ts desc limit ?",
                     (since, limit)).fetchall()


def status_text(c=None, now=None):
    c = c or db()
    now = now or time.time()
    m = mode()
    lr = kv_get(c, "last_run") or {}
    q = " · ".join(f"{k} {'✅' if v.get('ok') else '❌'}" for k, v in (lr.get("quellen") or {}).items()) or "–"
    n7 = c.execute("select count(*) from hits where ts>=? and sent>=0", (int(now) - 7 * 86400,)).fetchone()[0]
    mute = f"🔕 stumm bis {time.strftime('%H:%M', time.localtime(m['mute_until']))}" if muted(now) else "🔔 laut"
    return (f"🛰 Radar {'an' if m['radar'] else 'aus'} · letzter Lauf {fmt_ts(lr.get('ts'))} · {q}\n"
            f"Treffer 7 T: {n7} · {mute} · KI {time.strftime('%m/%Y')}: {usd(month_cost(c))} / {usd(BUDGET)} $")


def usd(x):
    return f"{x:.2f}".replace(".", ",")


def radar_text(c=None):
    c = c or db()
    lr = kv_get(c, "last_run") or {}
    lines = [status_text(c)]
    q = lr.get("quellen") or {}
    bad = [f"{k}: {v.get('err', '?')}" for k, v in q.items() if not v.get("ok")]
    if bad:
        lines.append("⚠️ " + " · ".join(bad))
    inv = load_inventory()
    if inv:
        per = {}
        for it in inv.get("items", []):
            per[it["target"]] = per.get(it["target"], 0) + 1
        lines.append("📦 Inventar: " + " · ".join(f"{k} {v}" for k, v in per.items())
                     + (f" · ⚠️ {'; '.join(inv.get('fehler'))}" if inv.get("fehler") else ""))
    rows = recent_hits(c)
    lines.append("\nTreffer 30 T:" if rows else "\nKeine Treffer in den letzten 30 Tagen.")
    nq = c.execute("select count(*) from hits where sent=-2 and ts>=?", (int(time.time()) - 30 * 86400,)).fetchone()[0]
    for a, t, ts, verdict, sent in rows:
        lines.append(f"• {time.strftime('%d.%m.', time.localtime(ts))} {a} → {t}"
                     + (" (ungeprüft)" if verdict == "ungeprüft" else "") + (" ⏳" if sent == 0 else ""))
    if nq:
        lines.append(f"🔇 {nq} leise (Produkt passt, Version unklar – nicht gemeldet)")
    return "\n".join(lines)


def inventory_text(inv=None):
    inv = inv or load_inventory()
    if not inv:
        return "📦 Noch kein Inventar – 🔄 startet einen Lauf."
    by = {}
    for it in inv.get("items", []):
        s = f"{it['name']} {it['version']}" if it.get("version") else it["name"]
        lst = by.setdefault(it["target"], [])
        if s not in lst:
            lst.append(s)
    lines = [f"📦 Inventar · {fmt_ts(inv.get('erstellt'))}"]
    for t, xs in by.items():
        lines.append(f"{t}: {', '.join(xs)}")
    if inv.get("fehler"):
        lines.append("⚠️ " + "; ".join(inv["fehler"]))
    return "\n".join(lines)[:3900]


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd == "run":
        res = run()
        print(time.strftime("%F %T"), summary_line(res), flush=True)
        return 0
    if cmd == "dry":
        job = "--job" in argv
        at = next((argv[i + 1] for i, x in enumerate(argv) if x == "--at" and i + 1 < len(argv)), None)
        now = time.mktime(time.strptime(at, "%Y-%m-%dT%H:%M")) if at else None   # Lauf nachbauen (Ortszeit)
        res = run(dry=True, job=job, now=now, fresh="--fresh" in argv)
        if res.get("skip"):
            print(res["skip"]); return 0
        print("## Quellen")
        for k, v in res["quellen"].items():
            print(f"{k}: {'ok' if v['ok'] else 'FEHLER'} · {v['n']} Meldungen" + (f" · {v.get('err')}" if not v["ok"] else ""))
        print(f"\n## Inventar: {res['inventar']} Einträge" + (f" · Fehler: {res['inventar_fehler']}" if res["inventar_fehler"] else ""))
        inv = load_inventory()
        by = {}
        for it in inv.get("items", []):
            s = f"{it['name']} {it['version']}" if it.get("version") else it["name"]
            by.setdefault(it["target"], [])
            if s not in by[it["target"]]:
                by[it["target"]].append(s)
        for t, xs in by.items():
            print(f"{t}: {', '.join(xs)}")
        print(f"\n## Abgleich: {res['meldungen']} Meldungen · {res['kandidaten']} Kandidaten · {res['neu']} neu · "
              f"{len(res['treffer'])} melden · {res['leise']} leise · {res['verworfen_ki']} von KI verworfen"
              + (" · NVD-Rückstau" if res["rueckstau"] else ""))
        print("\n## Nachricht (würde gesendet)\n" + (res["nachricht"] or "keine"))
        print("\n## Treffer (trocken, nicht gesendet)")
        for t in res["treffer"]:
            print(t + "\n")
        if not res["treffer"]:
            print("keine")
        print(f"## Kosten: {res['ki_aufrufe']} KI-Aufrufe · {res['ki_kosten']:.4f} $ · Monat {res['ki_monat']:.4f} / "
              f"{BUDGET:.2f} $ · Dauer {res['dauer_s']} s")
        return 0
    if cmd == "inventory":
        inv = build_inventory()
        save_inventory(inv)
        print(inventory_text(inv))
        return 0
    if cmd == "status":
        print(status_text().replace("\n", " · "))
        return 0
    print("Aufruf: radar.py run | dry [--job] [--at JJJJ-MM-TTTHH:MM --fresh] | inventory | status")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
