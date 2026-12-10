#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Wöchentlicher Sicherheitsbericht für pi-base + pi-services (läuft auf pi-base, kein sudo).

  python3 report.py weekly              Bericht ins Thema „security“ (cron So 18:00)
  python3 report.py send <chat> [thread] Bericht auf Abruf (Admin-Bot /sicherheit)
  python3 report.py preview [--ai]      nur ausgeben, nichts senden (Jobs); --ai testet den KI-Text

Daten: pi-base lokal (scan.py quick), pi-services über den SSH-Forced-Command ops/admin/agent.sh secscan
(nur lesend, ohne Argumente). Trivy-Ergebnisse kommen aus dem Sonntagslauf (scan.py full).
Absender: Security-Bot (bot-security.env), sonst Admin-Bot. Alles hier, damit ein eigener
Security-Bot das Modul später direkt nutzen kann (build_report / deliver).
"""
import fcntl, html, json, os, re, sqlite3, subprocess, sys, time, uuid, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "lib"))
sys.path.insert(0, str(HERE))
import hl  # noqa: E402
import scan  # noqa: E402
import ai  # noqa: E402

HOSTS = {"pi-base": None, "pi-services": hl.setting("PI_SERVICES_SSH", "pi@pi-services")}
ICON = {"pi-base": "🖥", "pi-services": "🏠"}
KEY = str(Path.home() / ".ssh/admin_pi_services")
DATA = scan.DATA
SENTINEL_DB = Path.home() / "sentinel-data/sentinel.db"
SEV_ORDER = {"hoch": 0, "mittel": 1, "niedrig": 2}
SEV_ICON = {"hoch": "🔴", "mittel": "🟡", "niedrig": "⚪"}
STALE_DAYS = 8
WTAG = ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"]


# ---------- Daten holen ----------
def remote(host, timeout=120):
    try:
        p = subprocess.run(["ssh", "-i", KEY, "-o", "ConnectTimeout=10", "-o", "BatchMode=yes",
                            "-o", "StrictHostKeyChecking=accept-new", HOSTS[host], "secscan"],
                           capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError) as e:
        return {"host": host, "error": f"nicht erreichbar ({type(e).__name__})"}
    for line in reversed(p.stdout.splitlines()):
        if line.startswith("{"):
            try:
                return json.loads(line)
            except ValueError:
                break
    return {"host": host, "error": (p.stdout + p.stderr).strip()[-150:] or f"rc {p.returncode}"}


def gather():
    out = {}
    for h, target in HOSTS.items():
        if target is None:
            try:
                out[h] = scan.quick(h)
            except Exception as e:
                out[h] = {"host": h, "error": f"{type(e).__name__}: {e}"[:150]}
        else:
            out[h] = remote(h)
    return out


def sentinel_alarms(path=SENTINEL_DB, days=7):
    """Alarme der letzten Woche aus security/sentinel/ (falls vorhanden). Tabelle alerts(ts …). -> int|None"""
    if not Path(path).exists():
        return None
    try:
        c = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
        n = c.execute("select count(*) from alerts where ts >= ?", (int(time.time()) - days * 86400,)).fetchone()[0]
        c.close()
        return int(n)
    except sqlite3.Error:
        return None


# ---------- Bewertung ----------
def tilde(p):
    return re.sub(r"^/home/[^/]+/", "~/", p or "")


def _f(sev, host, kind, text, fix=None):
    return {"sev": sev, "host": host, "kind": kind, "text": text, "fix": fix}


def image_fix(img, containers):
    """Konkreter Update-Befehl für ein Image (aus den Compose-Labels) -> (fix|None, hinweis)."""
    c = next((c for c in containers if c.get("image") == img and c.get("compose_file")), None)
    tag = img.rsplit(":", 1)[1] if ":" in img.rsplit("/", 1)[-1] else "latest"
    if not c:
        return None, "Container ohne Compose – Image neu ziehen"
    f, svc = tilde(c["compose_file"]), c.get("compose_service") or ""
    base = img.split(":")[0]
    if base in (f"{c.get('compose_project')}-{svc}", f"{c.get('compose_project')}_{svc}"):
        d = f.rsplit("/", 1)[0]
        return f"cd {d} && docker compose build --pull {svc} && docker compose up -d {svc}", "selbst gebaut"
    if re.fullmatch(r"v?\d+\.\d+\.\d+.*", tag):
        return None, f"Version {tag} fest eingetragen – neues Tag in {f} setzen"
    return f"docker compose -f {f} pull {svc} && docker compose -f {f} up -d {svc}", ""


def evaluate(hosts, now=None):
    """Rohdaten -> sortierte Befunde [{sev, host, kind, text, fix}]."""
    now = now or time.time()
    out = []
    for h, d in hosts.items():
        if not d or d.get("error"):
            out.append(_f("mittel", h, "offline", f"{h}: keine Daten ({(d or {}).get('error', '?')})"))
            continue
        apt = d.get("apt") or {}
        sec = apt.get("security") or []
        nsec = apt.get("security_n", len(sec))
        if nsec:
            names = ", ".join(s["pkg"] for s in sec[:5]) + (" …" if nsec > 5 else "")
            out.append(_f("mittel", h, "apt", f"{h}: {nsec} Sicherheitsupdates offen ({names})",
                          "sudo apt update && sudo apt full-upgrade"))
        elif apt.get("total"):
            out.append(_f("niedrig", h, "apt", f"{h}: {apt['total']} Updates offen (keine Sicherheitsupdates)",
                          "sudo apt update && sudo apt full-upgrade"))
        age = apt.get("lists_age_days")
        if age is not None and age > 7:
            out.append(_f("niedrig", h, "apt-alt", f"{h}: Paketlisten {age:.0f} Tage alt – neue Updates unbekannt",
                          "sudo apt update"))
        nr = d.get("neustart") or {}
        if nr.get("required"):
            why = f"neuer Kernel {nr['kernel_newer']}" if nr.get("kernel_newer") else "Pakete verlangen Neustart"
            out.append(_f("mittel", h, "reboot", f"{h}: Neustart nötig ({why})", "sudo reboot"))
        ssh = d.get("ssh") or {}
        log = d.get("ssh_log") or {}
        if ssh.get("permitrootlogin") == "yes":
            out.append(_f("hoch", h, "ssh-root", f"{h}: SSH erlaubt Root-Login mit Passwort"))
        if ssh.get("permitemptypasswords") == "yes":
            out.append(_f("hoch", h, "ssh-root", f"{h}: SSH erlaubt leere Passwörter"))
        if ssh.get("passwordauthentication") == "yes":
            okm = log.get("ok") or {}
            pw_used = okm.get("password", 0) + okm.get("keyboard-interactive/pam", 0)
            hint = (f" – du hast dich {pw_used}× mit Passwort angemeldet: erst Schlüssel einrichten" if pw_used
                    else " – Logins der Woche nur per Schlüssel" if okm.get("publickey") else "")
            out.append(_f("mittel", h, "ssh-pass", f"{h}: SSH-Passwort-Login an{hint}",
                          "echo 'PasswordAuthentication no' | sudo tee /etc/ssh/sshd_config.d/10-nopass.conf"
                          " && sudo systemctl reload ssh"))
        if not ssh.get("lesbar", True):
            out.append(_f("niedrig", h, "ssh-pass", f"{h}: SSH-Konfiguration nicht vollständig lesbar"))
        if log and not log.get("lesbar"):
            out.append(_f("niedrig", h, "journal", f"{h}: SSH-Log nicht lesbar",
                          "sudo bash ~/homelab/ops/tools/secreport-setup.sh"))
        elif log.get("fehl"):
            pub = {ip: e for ip, e in (log.get("fehl_quellen") or {}).items() if e.get("scope") == "öffentlich"}
            if pub:
                out.append(_f("hoch", h, "ssh-fail", f"{h}: {sum(e['n'] for e in pub.values())} fehlgeschlagene "
                              f"SSH-Logins von öffentlichen IPs ({', '.join(list(pub)[:3])}) – Pi ist von außen erreichbar?"))
            elif log["fehl"] >= 20:
                out.append(_f("mittel", h, "ssh-fail", f"{h}: {log['fehl']} fehlgeschlagene SSH-Logins (LAN/Tailscale)"))
            else:
                out.append(_f("niedrig", h, "ssh-fail", f"{h}: {log['fehl']} fehlgeschlagene SSH-Logins (LAN/Tailscale)"))
        cons = (d.get("docker") or {}).get("containers") or []
        owner = {str(p.get("host_port")): c["name"] for c in cons for p in c.get("ports") or []}
        lan_low = []
        for e in d.get("ports") or []:
            sev, why = scan.rate_port(e, owner.get(str(e["port"]), ""))
            name = owner.get(str(e["port"])) or scan.KNOWN.get(e["port"]) or e.get("proc") or "?"
            if sev == "niedrig":
                lan_low.append(f"{e['port']} {name}")
            elif sev in ("hoch", "mittel"):
                out.append(_f(sev, h, "port-public" if sev == "hoch" else "port-lan",
                              f"{h}: Port {e['port']}/{e['proto']} ({name}) {why} [{e['addr']}]"))
        if lan_low:
            ts = (d.get("tailscale") or {}).get("ip") or "<Tailscale-IP>"
            out.append(_f("niedrig", h, "port-lan", f"{h}: im ganzen LAN erreichbar: {', '.join(lan_low)} "
                          f"(enger: in der Compose-Datei \"{ts}:PORT:PORT\")"))
        for c in cons:
            if c.get("privileged"):
                out.append(_f("hoch", h, "privileged", f"{h}: Container {c['name']} läuft privilegiert"))
            if c.get("docker_sock"):
                out.append(_f("hoch", h, "docker-sock", f"{h}: Container {c['name']} hat den Docker-Socket (= root auf dem Pi)"))
            if c.get("pid_host"):
                out.append(_f("mittel", h, "privileged", f"{h}: Container {c['name']} sieht alle Prozesse (pid: host)"))
        hostnet = [c["name"] for c in cons if c.get("net") == "host"]
        cons = [c for c in cons if c.get("compose_project") not in scan.LAB_PROJECTS]   # Lab: root/Images gewollt
        if hostnet:
            out.append(_f("niedrig", h, "hostnet", f"{h}: Host-Netz: {', '.join(hostnet)}"))
        root = [c["name"] for c in cons if c.get("user") in ("root", "0", "0:0")]
        if root:
            out.append(_f("niedrig", h, "root-container", f"{h}: als root im Container: {', '.join(root)}"))
        perms = d.get("rechte") or []
        if perms:
            sev = "hoch" if any(p.get("welt_schreibbar") for p in perms) else "mittel"
            out.append(_f(sev, h, "perms", f"{h}: Secret-Dateien für andere lesbar: "
                          + ", ".join(f"{p['pfad']} ({p['modus']})" for p in perms[:4]),
                          "chmod 600 " + " ".join(p["pfad"] for p in perms[:6])))
        if (d.get("tailscale") or {}).get("funnel"):
            out.append(_f("hoch", h, "funnel", f"{h}: Tailscale Funnel aktiv – Dienst aus dem Internet erreichbar",
                          "sudo tailscale funnel reset"))
        out += trivy_findings(h, d.get("trivy"), cons, now)
    out.sort(key=lambda f: (SEV_ORDER[f["sev"]], f["fix"] is None, f["host"]))
    return out


def trivy_findings(h, t, cons, now):
    out = []
    if not t:
        return [_f("niedrig", h, "trivy-alt", f"{h}: noch kein Trivy-Scan (läuft sonntags)")]
    age = (now - t.get("start", 0)) / 86400
    if age > STALE_DAYS:
        out.append(_f("niedrig", h, "trivy-alt", f"{h}: Trivy-Scan {age:.0f} Tage alt"))
    for img, s in (t.get("images") or {}).items():
        fix, note = image_fix(img, cons)
        short = img.split("/")[-1]
        if s.get("critical_fixbar"):
            out.append(_f("mittel", h, "vuln-image", f"{h}: {short}: {s['critical_fixbar']} kritische Lücken mit Fix"
                          f" ({', '.join(v['id'] for v in s['top'][:2])})" + (f" – {note}" if note else ""), fix))
        elif s.get("fixbar"):
            out.append(_f("niedrig", h, "vuln-image", f"{h}: {short}: {s['fixbar']} hohe/kritische Lücken mit Fix"
                          + (f" – {note}" if note else ""), fix))
        elif s.get("critical") or s.get("high"):
            out.append(_f("niedrig", h, "vuln-nofix", f"{h}: {short}: {s['critical']} kritisch/{s['high']} hoch, "
                          "noch kein Fix (abwarten, Image aktuell halten)"))
    r = t.get("repo")
    if r:
        if r.get("secrets"):
            out.append(_f("hoch", h, "secret", "Repo: mögliche Secrets: " + ", ".join(
                f"{s['datei']}:{s['zeile']} ({s['regel']})" for s in r["secrets"][:4])))
        for m in r.get("misconfig") or []:
            out.append(_f("mittel" if m["sev"] == "CRITICAL" else "niedrig", h, "dockerfile",
                          f"Repo: {m['datei']}: {m['titel']} ({m['id']})"))
        if r.get("critical_fixbar"):
            out.append(_f("mittel", h, "vuln-image", f"Repo-Abhängigkeiten: {r['critical_fixbar']} kritische Lücken mit Fix"))
    if (t.get("temp_max") or 0) >= 80:
        out.append(_f("mittel", h, "hot", f"{h}: Scan bis {t['temp_max']} °C warm"))
    for e in (t.get("fehler") or [])[:3]:
        out.append(_f("niedrig", h, "trivy-alt", f"{h}: Trivy: {e}"))
    return out


def ampel(findings):
    sevs = {f["sev"] for f in findings}
    return "🔴" if "hoch" in sevs else "🟡" if "mittel" in sevs else "🟢"


# ---------- Lern-Happen ----------
LESSONS = {
    "apt": ("Offene Sicherheitsupdates heißen: Die Lücke ist öffentlich bekannt, oft mit fertigem Exploit.",
            "Ein Angreifer im Netz sucht per Versionsabgleich nach genau diesen Paketen und nutzt den Exploit.",
            "Regelmäßig `apt update` + `full-upgrade`, Sicherheitsupdates notfalls automatisch (unattended-upgrades).",
            "Vulnerabilities 101"),
    "apt-alt": ("Alte Paketlisten machen blind: apt kennt neue Sicherheitsupdates gar nicht.",
                "Der Angreifer profitiert von jeder Lücke, die du nicht siehst.",
                "Paketlisten täglich auffrischen (secreport-setup.sh) und Updates zeitnah einspielen.",
                "Linux System Hardening"),
    "reboot": ("Ein neuer Kernel wirkt erst nach dem Neustart – bis dahin läuft der alte, verwundbare.",
               "Kernel-Lücken sind der klassische Weg von einem normalen Nutzer zu root (Privilege Escalation).",
               "Nach Kernel-Updates zeitnah neu starten.", "Linux Privilege Escalation"),
    "ssh-pass": ("SSH mit Passwort lässt sich durch Raten angreifen, Schlüssel nicht.",
                 "Mit Hydra probiert ein Angreifer im LAN Tausende Passwörter gegen Port 22.",
                 "Nur Schlüssel erlauben (PasswordAuthentication no), vorher den Schlüssel-Login testen.", "Hydra"),
    "ssh-root": ("Root-Login per SSH gibt bei einem erratenen Passwort sofort volle Kontrolle.",
                 "Brute-Force direkt auf root – ein Treffer reicht.", "PermitRootLogin no setzen.",
                 "Linux System Hardening"),
    "ssh-fail": ("Fehlgeschlagene Logins sind das typische Muster von Passwort-Raten.",
                 "Viele Versuche von einer IP = Brute-Force; Versuche von öffentlichen IPs = der Pi ist offen im Netz.",
                 "Quelle prüfen, Passwort-Login abschalten, Portfreigaben im Router schließen.", "Intro to Logs"),
    "port-lan": ("Jeder lauschende Port ist Angriffsfläche; 0.0.0.0 heißt: von jedem Gerät im LAN erreichbar.",
                 "Ein Angreifer im WLAN findet die Dienste per Nmap-Portscan und testet Standard-Passwörter.",
                 "Dienste nur an 127.0.0.1 oder die Tailscale-IP binden. Achtung: Docker-Ports umgehen ufw.",
                 "Nmap Basic Port Scans"),
    "port-public": ("Ein Dienst an einer öffentlichen IP ist aus dem ganzen Internet erreichbar.",
                    "Internet-Scanner (Shodan & Co.) finden ihn in Stunden und testen bekannte Lücken.",
                    "Freigabe schließen, Dienst an Tailscale binden.", "Nmap Live Host Discovery"),
    "privileged": ("Ein privilegierter Container hat fast alle Rechte des Hosts.",
                   "Wer den Container übernimmt, bricht zum Pi aus (Container Escape) und ist root.",
                   "privileged/pid: host entfernen, nur nötige Capabilities geben.", "Container Vulnerabilities"),
    "docker-sock": ("Der Docker-Socket im Container ist gleichbedeutend mit root auf dem Host.",
                    "Der Angreifer startet über den Socket einen neuen Container mit / als Volume und übernimmt den Pi.",
                    "Socket nicht einbinden oder nur über einen lesenden Proxy.", "The Docker Rodeo"),
    "hostnet": ("Host-Netz heißt: Der Container teilt sich alle Netzwerkschnittstellen mit dem Pi.",
                "Ein übernommener Container erreicht alle lokalen Dienste, auch die nur an 127.0.0.1.",
                "Host-Netz nur, wo nötig (DNS, Discovery), sonst Ports gezielt freigeben.", "Intro to Docker"),
    "root-container": ("Prozesse als root im Container machen jeden Ausbruch gefährlicher.",
                       "Nach einer Lücke im Dienst ist der Angreifer root im Container – ein Schritt näher am Host.",
                       "USER im Dockerfile bzw. user: in Compose setzen.", "Container Vulnerabilities"),
    "dockerfile": ("Trivy prüft Dockerfiles auf riskante Muster (z. B. root, fehlende Versionen).",
                   "Ein Image mit root und vielen Werkzeugen erleichtert jeden nächsten Schritt nach einem Einbruch.",
                   "USER setzen, Basis-Image und Pakete fest versionieren.", "Container Vulnerabilities"),
    "vuln-image": ("Kritische Lücken mit Fix in einem Image heißen: Es gibt schon eine sichere Version.",
                   "Der Angreifer gleicht die Paketversionen im Dienst mit öffentlichen CVEs ab und nutzt den Exploit.",
                   "Image neu ziehen bzw. bauen und Container neu starten.", "Vulnerability Capstone"),
    "vuln-nofix": ("Lücke ohne Fix: Der Hersteller hat noch nicht reagiert.",
                   "Ausnutzbar bleibt sie trotzdem, wenn der Dienst erreichbar ist.",
                   "Erreichbarkeit begrenzen (nur Tailscale) und das Image aktuell halten.", "Vulnerabilities 101"),
    "secret": ("Ein Secret im Git-Repo bleibt im Verlauf, auch wenn die Datei gelöscht wird.",
               "Wer das Repo liest, nutzt den Schlüssel direkt – das häufigste Leck überhaupt.",
               "Secret sofort ersetzen (rotieren) und aus dem Verlauf entfernen.", "Git Happens"),
    "perms": ("Secret-Dateien mit Rechten 644 kann jeder Nutzer und Dienst auf dem Pi lesen.",
              "Nach einem Einbruch in irgendeinen Dienst liest der Angreifer Tokens und Schlüssel mit.",
              "chmod 600 auf Secret-Dateien, Ordner 700.", "Linux Fundamentals Part 3"),
    "journal": ("Ohne lesbares Log siehst du Angriffe nicht.", "Ein Angreifer verlässt sich darauf, dass niemand hinschaut.",
                "Lesezugriff aufs Journal einrichten (secreport-setup.sh).", "Intro to Logs"),
    "funnel": ("Tailscale Funnel macht einen Dienst öffentlich im Internet erreichbar.",
               "Jeder kann ihn aufrufen – Login-Seiten werden gezielt angegriffen.",
               "Funnel abschalten, wenn nicht ausdrücklich gewollt.", "Nmap Live Host Discovery"),
}
ROTATE = ["port-lan", "ssh-pass", "docker-sock", "secret", "apt", "perms", "ssh-fail", "vuln-image"]


def lesson(findings, week=None):
    kinds = [f["kind"] for f in findings if f["kind"] in LESSONS]
    k = kinds[0] if kinds else ROTATE[(week if week is not None else int(time.strftime("%V"))) % len(ROTATE)]
    return k, LESSONS[k]


def lesson_text(findings, week=None):
    k, (was, angriff, fix, thm) = lesson(findings, week)
    return f"📚 Lern-Happen: {was} {angriff} {fix} (TryHackMe: {thm})"


# ---------- Formatierung ----------
def esc(s):
    return html.escape(str(s), quote=False)


def tg_html(text):
    """Klartext mit `Befehlen` -> Telegram-HTML (<code> = zum Kopieren antippen)."""
    parts = re.split(r"`([^`]+)`", text)
    return "".join(f"<code>{esc(p)}</code>" if i % 2 else esc(p) for i, p in enumerate(parts))


def top3(findings):
    picks = [f for f in findings if f["sev"] in ("hoch", "mittel")]
    picks += [f for f in findings if f["sev"] == "niedrig" and f["fix"]]
    return picks[:3]


def host_lines(h, d):
    ic = ICON.get(h, "🖥")
    if not d or d.get("error"):
        return [f"{ic} {h} ⚠️ keine Daten"]
    nr, apt = d.get("neustart") or {}, d.get("apt") or {}
    t = d.get("temp")
    head = f"{ic} {h} · up {nr.get('uptime_days', '?')} d · {t if t is not None else '?'} °C"
    upd = f"Updates {apt.get('total', '?')} ({apt.get('security_n', len(apt.get('security') or []))} Sicherheit)"
    if nr.get("required"):
        upd += " · Neustart nötig"
    ssh, log = d.get("ssh") or {}, d.get("ssh_log") or {}
    sl = "SSH: Passwort " + ("an" if ssh.get("passwordauthentication") == "yes" else "aus")
    sl += f" · Fehlversuche 7 d: {log['fehl']}" if log.get("lesbar") else " · Log nicht lesbar"
    groups = {}
    cons = (d.get("docker") or {}).get("containers") or []
    owner = {str(p.get("host_port")): c["name"] for c in cons for p in c.get("ports") or []}
    for e in d.get("ports") or []:
        if e["scope"] in ("localhost", "docker"):
            groups.setdefault("lokal", set()).add(str(e["port"]))
        else:
            n = owner.get(str(e["port"])) or scan.KNOWN.get(e["port"], "")
            groups.setdefault({"alle": "LAN", "lan": "LAN", "tailscale": "TS"}.get(e["scope"], e["scope"]), set()).add(
                f"{e['port']}" + (f" {n.split(' ')[0]}" if n else ""))
    pl = "Ports " + " · ".join(f"{k}: {', '.join(sorted(v, key=lambda x: int(x.split()[0])))}"
                               for k, v in groups.items() if k != "lokal")
    if groups.get("lokal"):
        pl += f" · lokal: {len(groups['lokal'])}"
    lines = [head, upd, sl, pl]
    t = d.get("trivy")
    if t:
        imgs = " · ".join(f"{img.split('/')[-1].split(':')[0]} {s['critical']}K/{s['high']}H"
                          for img, s in (t.get("images") or {}).items())
        stamp = time.strftime("%d.%m.", time.localtime(t.get("start", 0)))
        lines.append(f"Images ({stamp}, {round((t.get('dauer_s') or 0) / 60)} Min, max {t.get('temp_max')} °C): {imgs or '–'}")
        if t.get("lab_uebersprungen"):
            lines.append(f"Lab (absichtlich verwundbar, nicht gescannt): {', '.join(t['lab_uebersprungen'])}")
        r = t.get("repo")
        if r:
            lines.append(f"Repo: Secrets {len(r.get('secrets') or [])} · Konfig {len(r.get('misconfig') or [])}"
                         f" · Abhängigkeiten {r.get('critical', 0)}K/{r.get('high', 0)}H")
    return lines


def facts(hosts, alarms=None):
    blocks = ["\n".join(host_lines(h, d)) for h, d in hosts.items()]
    if alarms is not None:
        blocks.append(f"🚨 Alarme diese Woche: {alarms}")
    return "\n\n".join(blocks)


def plain_summary(findings, week=None):
    n = {s: sum(f["sev"] == s for f in findings) for s in SEV_ORDER}
    lines = [f"{ampel(findings)} Gesamtlage: {n['hoch']} hoch · {n['mittel']} mittel · {n['niedrig']} niedrig"]
    t = top3(findings)
    if t:
        lines.append("Top-3:")
        for i, f in enumerate(t, 1):
            lines.append(f"{i}. {SEV_ICON[f['sev']]} {f['text']}" + (f" – `{f['fix']}`" if f["fix"] else ""))
    else:
        lines.append("Keine Befunde.")
    lines.append(lesson_text(findings, week))
    return "\n".join(lines)


def ai_payload(hosts, findings, week=None):
    k, (was, angriff, fix, thm) = lesson(findings, week)
    compact = {}
    for h, d in hosts.items():
        if not d or d.get("error"):
            compact[h] = {"fehler": (d or {}).get("error")}
            continue
        t = d.get("trivy") or {}
        compact[h] = {"updates": (d.get("apt") or {}).get("total"),
                      "sicherheitsupdates": [s["pkg"] for s in (d.get("apt") or {}).get("security") or []][:10],
                      "neustart": (d.get("neustart") or {}).get("required"),
                      "ssh_passwort": (d.get("ssh") or {}).get("passwordauthentication"),
                      "ssh_fehlversuche": (d.get("ssh_log") or {}).get("fehl"),
                      "images": {i: {k2: s.get(k2) for k2 in ("critical", "high", "fixbar")}
                                 | {"top": [v["id"] + " " + v["pkg"] for v in s.get("top", [])[:3]]}
                                 for i, s in (t.get("images") or {}).items()}}
    return {"ampel": ampel(findings), "datum": time.strftime("%d.%m.%Y"),
            "befunde": [{k2: f[k2] for k2 in ("sev", "host", "text", "fix")} for f in findings[:12]],
            "hosts": compact, "lern_hinweis": {"thema": k, "bedeutung": was, "angreifer": angriff,
                                               "behebung": fix, "tryhackme": thm}}


def build_report(use_ai=True, hosts=None, key=None, conn=None, week=None):
    """-> dict(text=Telegram-HTML, plain=Klartext, raw=Rohdaten, ai_info=…)"""
    hosts = hosts if hosts is not None else gather()
    findings = evaluate(hosts)
    alarms = sentinel_alarms()
    ai_text, info = None, "aus"
    if use_ai:
        if key is None:
            hl.load_env("ai.env")
            key = os.environ.get("ANTHROPIC_API_KEY")
        conn = conn or ai.db(DATA / "ai.db")
        ai_text, info = ai.summarize(ai_payload(hosts, findings, week), key, conn)
    core = ("🤖 " + ai_text) if ai_text else plain_summary(findings, week)
    head = f"🛡 Sicherheitsbericht · {WTAG[time.localtime().tm_wday]} {time.strftime('%d.%m. %H:%M')}"
    plain = f"{head}\n\n{core}\n\n{facts(hosts, alarms)}"[:3600]
    raw = {"erstellt": int(time.time()), "ampel": ampel(findings), "befunde": findings, "hosts": hosts,
           "ki": info, "alarme": alarms}
    return {"text": tg_html(plain), "plain": plain, "raw": raw, "ai_info": info}


# ---------- Senden ----------
def token():
    return hl.bot_token("security") or hl.bot_token("admin"), ("security" if hl.bot_token("security") else "admin")


def multipart(fields, files):
    b = uuid.uuid4().hex
    parts = []
    for k, v in fields.items():
        parts.append(f"--{b}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode())
    for k, (name, data, ctype) in files.items():
        parts.append(f"--{b}\r\nContent-Disposition: form-data; name=\"{k}\"; filename=\"{name}\"\r\n"
                     f"Content-Type: {ctype}\r\n\r\n".encode() + data + b"\r\n")
    parts.append(f"--{b}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={b}"


def send_document(tok, to, name, data, caption=""):
    fields = {k: v for k, v in to.items() if v is not None}
    if caption:
        fields["caption"] = caption
    body, ctype = multipart(fields, {"document": (name, data, "application/json")})
    req = urllib.request.Request(f"https://api.telegram.org/bot{tok}/sendDocument", data=body,
                                 headers={"Content-Type": ctype})
    return json.load(urllib.request.urlopen(req, timeout=60))


def deliver(rep, to, api=hl.api, doc=send_document):
    """Bericht + Rohdaten-Datei senden; IDs für /delete merken. -> [message_ids]"""
    tok, who = token()
    if not tok or not to.get("chat_id"):
        print("kein Token/Ziel – nur Ausgabe:\n" + rep["plain"])
        return []
    mids = []
    try:
        r = api(tok, "sendMessage", **to, text=rep["text"], parse_mode="HTML", disable_web_page_preview="true")
    except Exception as e:
        print("HTML abgelehnt, sende Klartext:", type(e).__name__, flush=True)
        r = api(tok, "sendMessage", **to, text=rep["plain"][:4000], disable_web_page_preview="true")
    mids.append(((r or {}).get("result") or {}).get("message_id"))
    data = json.dumps(rep["raw"], ensure_ascii=False, indent=1).encode()
    try:
        r = doc(tok, to, f"sicherheit-{time.strftime('%Y-%m-%d')}.json", data, "Rohdaten zum Nachlesen")
        mids.append(((r or {}).get("result") or {}).get("message_id"))
    except Exception as e:
        print("sendDocument", type(e).__name__, flush=True)
    try:
        import tgcmd
        log = tgcmd.MsgLog(who)
        for m in mids:
            log.remember(m, to.get("chat_id"))
    except Exception as e:
        print("MsgLog", e, flush=True)
    return mids


def locked():
    DATA.mkdir(parents=True, exist_ok=True)
    f = open(DATA / "report.lock", "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return f
    except OSError:
        f.close()
        return None


def main(argv):
    mode = argv[1] if len(argv) > 1 else ""
    if mode not in ("weekly", "send", "preview"):
        return "Aufruf: report.py weekly | send <chat> [thread] | preview [--ai]"
    lock = locked()
    if not lock:
        if mode == "send" and len(argv) > 2:
            tok, _ = token()
            to = {"chat_id": argv[2], **({"message_thread_id": argv[3]} if len(argv) > 3 and argv[3] else {})}
            if tok:
                hl.api(tok, "sendMessage", **to, text="⏳ Bericht läuft schon")
        return "läuft schon"
    t0 = time.time()
    rep = build_report(use_ai=(mode != "preview" or "--ai" in argv))
    if mode == "preview":
        print(rep["plain"])
        print(f"\n--- KI: {rep['ai_info']} · Dauer {time.time() - t0:.0f} s · Rohdaten {len(json.dumps(rep['raw']))} B"
              f" · Befunde {len(rep['raw']['befunde'])}")
        return 0
    if mode == "weekly":
        to = hl.target_kw("security")
    else:
        if len(argv) < 3:
            return "send <chat> [thread]"
        to = {"chat_id": argv[2], **({"message_thread_id": argv[3]} if len(argv) > 3 and argv[3] else {})}
    mids = deliver(rep, to)
    print(time.strftime("%F %T"), mode, "gesendet", mids, "KI:", rep["ai_info"], f"{time.time() - t0:.0f} s", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
