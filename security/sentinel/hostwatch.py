# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Pi-Wächter (beide Pis, jede Minute): SSH-Logins/Fehlversuche, sudo/su, Konsolen-Login (Journal),
neue Nutzer/Gruppen (/etc/passwd, /etc/group), authorized_keys, kritische Dateien, crontab,
neue lauschende Ports, neue/privilegierte Docker-Container. Kein sudo nötig (Journal: Gruppe adm/systemd-journal)."""
import base64
import glob
import grp
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

import core

HOME = Path.home()

# ---------- Parser (rein, getestet) ----------
SSH_OK = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[0-9A-Fa-f:.]+) port \d+"
                    r"(?: ssh2)?(?:: (?P<ktype>\S+) (?P<fp>SHA256:[A-Za-z0-9+/=]+))?")
SSH_FAIL = [re.compile(r"Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S*) from (?P<ip>[0-9A-Fa-f:.]+) port"),
            re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>[0-9A-Fa-f:.]+)")]
SUDO = re.compile(r"^\s*(?P<user>\S+) : (?P<rest>.*)$")
SU = re.compile(r"(?P<failed>FAILED SU )?\(to (?P<to>\S+)\) (?P<frm>\S+) on (?P<tty>\S+)")
LOGIN = re.compile(r"session opened for user (?P<user>[^\s(]+)")
PRIV_GROUPS = {"root", "sudo", "adm", "docker", "disk", "shadow", "wheel", "staff", "lxd", "systemd-journal"}
SUSPICIOUS = re.compile(r"(curl|wget)\b.*\|\s*(\S*/)?(ba|da|z)?sh\b|/dev/tcp/|\bnc(at)?\s+-[a-z]*e|base64\s+(-d|--decode)|"
                        r"python3? -c|bash -i|mkfifo|socat\b", re.I)
KEYTYPES = re.compile(r"^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-\S+|sk-\S+@openssh\.com)$")


def parse_ssh(msg):
    m = SSH_OK.search(msg or "")
    if m:
        return {"ev": "ok", **{k: m[k] for k in ("method", "user", "ip", "fp")}}
    if "Failed" in (msg or "") or "Invalid user" in (msg or ""):
        for r in SSH_FAIL:
            m = r.search(msg)
            if m:
                return {"ev": "fail", "user": m["user"], "ip": m["ip"]}
    return None


def parse_sudo(msg):
    """'pi : TTY=pts/0 ; PWD=/x ; USER=root ; COMMAND=/usr/bin/id' -> {ev, user, tty, cmd, target}"""
    m = SUDO.match(msg or "")
    if not m:
        return None
    rest = m["rest"]
    head, has_cmd, cmd = rest.partition("COMMAND=")
    fail = any(x in head for x in ("incorrect password", "NOT in sudoers", "password is required", "not allowed"))
    if not has_cmd and not fail:
        return None
    f = {}
    for part in head.split(" ; "):
        k, eq, v = part.strip().partition("=")
        if eq:
            f[k] = v
    return {"ev": "fail" if fail else "cmd", "user": m["user"], "tty": f.get("TTY", "?"),
            "cmd": cmd.strip(), "target": f.get("USER", "root")}


def fingerprint(b64):
    raw = base64.b64decode(b64 + "=" * (-len(b64) % 4))
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def split_opts(line):
    """authorized_keys-Zeile -> (optionen, keytype, blob, kommentar); Optionen dürfen Leerzeichen in "..." haben."""
    toks, cur, q = [], "", False
    for ch in line.strip():
        if ch == '"':
            q = not q
        if ch in " \t" and not q:
            if cur:
                toks.append(cur)
            cur = ""
        else:
            cur += ch
    if cur:
        toks.append(cur)
    for i, t in enumerate(toks):
        if KEYTYPES.match(t) and i + 1 < len(toks):
            return " ".join(toks[:i]), t, toks[i + 1], " ".join(toks[i + 2:])
    return None


def ak_entries(text):
    out = {}
    for line in (text or "").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        p = split_opts(line)
        if not p:
            continue
        opts, kt, blob, comment = p
        try:
            fp = fingerprint(blob)
        except Exception:
            continue
        out[fp] = {"type": kt, "comment": comment[:60], "forced": "command=" in opts}
    return out


def parse_passwd(text):
    u = {}
    for line in (text or "").splitlines():
        p = line.split(":")
        if len(p) >= 7 and p[2].isdigit():
            u[p[0]] = {"uid": int(p[2]), "home": p[5], "shell": p[6]}
    return u


def parse_group(text):
    g = {}
    for line in (text or "").splitlines():
        p = line.split(":")
        if len(p) >= 4:
            g[p[0]] = sorted(x for x in p[3].split(",") if x)
    return g


def login_shell(sh):
    return not re.search(r"(nologin|/false|/sync|/shutdown|/halt)$", sh or "")


def user_changes(old, new):
    """-> [(sev, key, text)]"""
    out = []
    for n, d in new.items():
        o = old.get(n)
        if o is None:
            if d["uid"] == 0 or d["uid"] >= 1000 or login_shell(d["shell"]):
                out.append(("🚨", f"user:{n}", f"neuer Nutzer {n} (uid {d['uid']}, {d['shell']})"))
        elif d["uid"] == 0 and o["uid"] != 0:
            out.append(("🚨", f"user:{n}", f"Nutzer {n} hat jetzt uid 0 (root)"))
        elif login_shell(d["shell"]) and not login_shell(o["shell"]):
            out.append(("🚨", f"user:{n}", f"Nutzer {n} kann sich jetzt anmelden ({d['shell']})"))
    return out


def group_changes(old, new):
    out = []
    for g in PRIV_GROUPS:
        added = set(new.get(g, [])) - set(old.get(g, []))
        for u in sorted(added):
            out.append(("🚨", f"group:{g}:{u}", f"{u} neu in Gruppe {g}"))
    return out


def parse_ss(text):
    """`ss -Htln` -> {'0.0.0.0:22', '[::]:22', '127.0.0.1:631', …}"""
    out = set()
    for line in (text or "").splitlines():
        p = line.split()
        if len(p) >= 4 and p[0] == "LISTEN":
            out.add(p[3])
        elif len(p) >= 5 and p[1] == "LISTEN":
            out.add(p[4])
    return out


def split_addr(a):
    addr, _, port = a.rpartition(":")
    return addr.strip("[]").split("%")[0], port


def port_relevant(a):
    addr, port = split_addr(a)
    if not port.isdigit():
        return False
    loop = addr.startswith("127.") or addr == "::1"
    return not (loop and int(port) >= 32768)   # flüchtige lokale Ports (Browser, Debugger) nicht melden


def topdirs(root=core.ROOT):
    """Ordnernamen des Repos: oberste Ebene + services/<name> (apply-*.sh spiegelt diese nach ~/<name>)."""
    try:
        r = Path(root)
        names = {p.name for p in r.iterdir() if p.is_dir() and not p.name.startswith(".")}
        if (r / "services").is_dir():
            names |= {p.name for p in (r / "services").iterdir() if p.is_dir()}
        return names
    except OSError:
        return set()


def cron_managed(line, tops, home=str(HOME)):
    """Zeile ruft nur Repo-Projekte auf (~/homelab/… oder ~/<projektordner>/…)."""
    if "homelab/" in line:
        return True
    refs = re.findall(r"(?:\$HOME|~|" + re.escape(home) + r")/([\w.-]+)/", line)
    return bool(refs) and all(r in tops or r.endswith("-data") for r in refs)


def container_facts(c, tops, home=str(HOME)):
    hc = c.get("HostConfig") or {}
    cfg = c.get("Config") or {}
    risky = []
    if hc.get("Privileged"):
        risky.append("privileged")
    if hc.get("PidMode") == "host":
        risky.append("pid=host")
    caps = {x.upper().replace("CAP_", "") for x in hc.get("CapAdd") or []}
    risky += sorted(f"cap {x}" for x in caps & {"SYS_ADMIN", "ALL", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH"})
    for m in c.get("Mounts") or []:
        src = m.get("Source") or ""
        if src.endswith("/docker.sock"):
            risky.append("docker.sock")
        elif src in ("/", "/etc", "/root", "/home"):
            risky.append(f"mount {src}")
    files = (cfg.get("Labels") or {}).get("com.docker.compose.project.config_files", "")
    managed = any(f.startswith(str(core.ROOT) + "/") or any(f.startswith(f"{home}/{t}/") for t in tops)
                  for f in files.split(",") if f)
    ports = sorted({b.get("HostPort") for bs in (hc.get("PortBindings") or {}).values() for b in (bs or [])
                    if b.get("HostPort")})
    return {"name": (c.get("Name") or "").lstrip("/"), "image": cfg.get("Image", "?"), "managed": managed,
            "risky": sorted(set(risky)), "ports": ports}


def file_sig(path):
    p = Path(path)
    try:
        if p.is_dir():
            st = p.stat()
            return f"dir:{st.st_mtime_ns}:{st.st_ctime_ns}"
        return "sha:" + hashlib.sha256(p.read_bytes()).hexdigest()[:32]
    except PermissionError:
        try:
            st = p.stat()   # nicht lesbar (sudoers): Änderung über Zeitstempel/Größe erkennen
            return f"stat:{st.st_mtime_ns}:{st.st_ctime_ns}:{st.st_size}:{st.st_ino}"
        except OSError:
            return "?"
    except FileNotFoundError:
        return "fehlt"
    except OSError:
        return "?"


CRIT = ("/etc/ssh/sshd_config", "/etc/sudoers", "/etc/ld.so.preload", "/etc/pam.d/sshd", "/etc/pam.d/sudo")


def watched_files(home=HOME):
    fixed = ["/etc/ssh/sshd_config", "/etc/sudoers", "/etc/sudoers.d", "/etc/ld.so.preload", "/etc/crontab",
             "/etc/rc.local", "/etc/pam.d/sshd", "/etc/pam.d/sudo", f"{home}/.bashrc", f"{home}/.profile",
             f"{home}/.ssh/rc"]
    globs = ["/etc/ssh/sshd_config.d/*", "/etc/cron.d/*", f"{home}/.config/homelab/*"]
    out = set(fixed)
    for g in globs:
        out.update(p for p in glob.glob(g) if os.path.isfile(p) and not p.endswith((".tmp", "~")))
    return sorted(out)


def accept_files(c, paths, now=None):
    """Eigene Änderung (setsecret.sh, agent.sh security-token) übernehmen: nur schon überwachte Dateien, nur wenn eine
    Basis existiert (sonst nimmt der nächste Lauf sie ohnehin auf). -> Kurztext"""
    if not core.kv_get(c, "base:files"):
        return "noch keine Basis"
    watched = set(watched_files())
    done = [p for p in (os.path.abspath(os.path.expanduser(x)) for x in paths) if p in watched]
    for p in done:
        core.put_known(c, "file", p, file_sig(p), now)
    c.commit()
    return f"übernommen: {len(done)}"


DIRLISTS = ["/etc/systemd/system", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly",
            str(HOME / ".config/systemd/user"), str(HOME / ".config/autostart")]


def dir_names(d, depth=2):
    out = []
    base = Path(d)
    if not base.is_dir():
        return out
    for root, dirs, files in os.walk(d):
        rel = os.path.relpath(root, d)
        if rel.count(os.sep) >= depth:
            dirs[:] = []
        out += [os.path.normpath(os.path.join(rel, f)) for f in files + [x for x in dirs if os.path.islink(os.path.join(root, x))]]
    return sorted(out)


# ---------- Ausführung ----------
def sh(cmd, timeout=30):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, "", str(e)


def journal_readable():
    names = set()
    for g in os.getgroups():
        try:
            names.add(grp.getgrgid(g).gr_name)
        except KeyError:
            pass
    return os.getuid() == 0 or bool(names & {"adm", "systemd-journal", "wheel"})


IDS = ["sshd", "sshd-session", "sshd-auth", "sudo", "su", "login"]


def read_journal(r):
    """Neue Journal-Einträge seit dem letzten Lauf. Erste Runde: nur Cursor merken (Basis)."""
    cur = core.kv_get(r.c, "journal_cursor")
    since = core.kv_get(r.c, "journal_since")
    args = ["journalctl", "--no-pager", "-o", "json", "-n", "5000" if (cur or since) else "1"] + \
        [x for i in IDS for x in ("-t", i)]
    if cur:
        args += ["--after-cursor", cur]
    elif since:
        args += ["--since", f"@{since}"]
    rc, out, err = sh(args, 60)
    if cur and rc != 0:     # Cursor ungültig (Journal rotiert) -> ab letzter Zeit
        rc, out, err = sh([a for a in args if a not in ("--after-cursor", cur)] + ["--since", f"@{since or r.now - 120}"], 60)
    entries = []
    for line in out.splitlines():
        try:
            entries.append(json.loads(line))
        except ValueError:
            continue
    ok = (rc != 127 and journal_readable() and "insufficient permissions" not in err
          and "No journal files" not in err)
    first = not r.baseline("journal")
    if entries:
        r.set("journal", "journal_cursor", entries[-1].get("__CURSOR"))
    r.set("journal", "journal_since", r.now)
    r.mark_base("journal")
    return ([] if first else entries), ok


def forced_fps(users):
    """Fingerprints von Schlüsseln mit Forced Command (Admin-Agent, Backup) – keine Shell, kein Alarm."""
    fps = set()
    for u in users:
        for f in ("authorized_keys", "authorized_keys2"):
            try:
                fps |= {fp for fp, d in ak_entries((Path(u) / ".ssh" / f).read_text()).items() if d["forced"]}
            except OSError:
                pass
    return fps


def handle_journal(r, entries, homes):
    cfg = r.cfg
    allow_fp = forced_fps(homes) | set(cfg["ssh_allow_fingerprints"])
    fails = core.kv_get(r.c, "ssh_fails", {}) or {}
    stats = {"ssh_ok_still": 0}
    for e in entries:
        ident = str(e.get("SYSLOG_IDENTIFIER", ""))
        msg = e.get("MESSAGE")
        if isinstance(msg, list):     # Journal liefert Nicht-UTF-8 als Bytes-Liste
            msg = bytes(msg).decode("utf-8", "replace")
        msg = str(msg or "")
        if ident.startswith("sshd"):
            s = parse_ssh(msg)
            if not s:
                continue
            if s["ev"] == "ok":
                if (s["fp"] and s["fp"] in allow_fp) or core.in_nets(s["ip"], cfg["ssh_allow_sources"]):
                    stats["ssh_ok_still"] += 1
                    continue
                how = " mit Passwort" if s["method"] in ("password", "keyboard-interactive/pam") else ""
                r.alert("ssh", f"ssh:{s['user']}:{s['ip']}",
                        f"SSH-Login {s['user']} von {s['ip']} ({core.ip_name(r.c, s['ip'])}){how}",
                        allow_key=f"ssh:{s['ip']}")
            else:
                fails.setdefault(s["ip"], []).append([r.now, s["user"][:20]])
        elif ident == "sudo":
            s = parse_sudo(msg)
            if not s:
                continue
            if s["tty"] == "unknown" and any(re.search(p, s["cmd"]) for p in cfg["sudo_allow_noninteractive"]):
                continue
            if s["ev"] == "fail":
                r.alert("sudo", f"sudofail:{s['user']}", f"sudo abgelehnt für {s['user']} ({s['tty']})")
            else:
                r.alert("sudo", f"sudo:{s['user']}", f"sudo von {s['user']} ({s['tty']}): {s['cmd'][:80]}",
                        allow_key=f"sudo:{s['user']}")
        elif ident == "su":
            m = SU.search(msg)
            if m:
                r.alert("su", f"su:{m['frm']}:{m['to']}",
                        f"su {'FEHLGESCHLAGEN ' if m['failed'] else ''}{m['frm']} → {m['to']} ({m['tty']})",
                        allow_key=f"sudo:{m['frm']}")
        elif ident == "login":
            m = LOGIN.search(msg)
            if m:
                r.alert("login", f"login:{m['user']}", f"Konsolen-Login {m['user']}", allow_key=f"login:{m['user']}")
    # Fehlversuche: je Quelle im Zeitfenster zählen
    win = int(cfg["fail_window_s"])
    fails = {ip: [x for x in v if x[0] > r.now - win] for ip, v in fails.items()}
    fails = {ip: v for ip, v in fails.items() if v}
    for ip, v in fails.items():
        if len(v) >= int(cfg["fail_threshold"]):
            users = ", ".join(sorted({u for _, u in v if u})[:4])
            r.alert("sshfail", f"sshfail:{ip}", f"{len(v)} SSH-Fehlversuche von {ip} ({core.ip_name(r.c, ip)})"
                    + (f": {users}" if users else ""), sev="⚠️", allow_key=f"ssh:{ip}")
    r.set("journal", "ssh_fails", fails)
    return stats


def diff_known(r, base, kind, cur, on_new=None, on_change=None, keep_gone=False):
    """Aktuellen Stand mit 'known' vergleichen. Erste Runde: nur speichern."""
    old = core.known(r.c, kind)
    first = not r.baseline(base)
    if not first:
        for k, v in cur.items():
            if k not in old:
                on_new and on_new(k, v)
            elif old[k] != v:
                on_change and on_change(k, old[k], v)
    if r.may_write(base):
        for k, v in cur.items():
            core.put_known(r.c, kind, k, v, r.now)
        if not keep_gone:
            for k in set(old) - set(cur):
                core.drop_known(r.c, kind, k)
        r.c.commit()
    r.mark_base(base)
    return old, first


def check_users(r):
    try:
        users = parse_passwd(Path("/etc/passwd").read_text())
        groups = parse_group(Path("/etc/group").read_text())
    except OSError:
        return []
    old_u = core.known(r.c, "passwd")
    old_g = core.known(r.c, "group")
    if r.baseline("users"):
        for sev, key, text in user_changes(old_u, users) + group_changes(old_g, groups):
            r.alert("user", key, text, sev=sev)
    if r.may_write("users"):
        r.c.execute("delete from known where kind in ('passwd','group')")
        for n, d in users.items():
            core.put_known(r.c, "passwd", n, d, r.now)
        for n, m in groups.items():
            core.put_known(r.c, "group", n, m, r.now)
        r.c.commit()
    r.mark_base("users")
    return [d["home"] for d in users.values() if d["uid"] >= 1000 and d["uid"] < 60000] + [str(HOME)]


def check_authkeys(r, homes):
    cur = {}
    for h in sorted(set(homes)):
        user = Path(h).name
        for f in ("authorized_keys", "authorized_keys2"):
            try:
                text = (Path(h) / ".ssh" / f).read_text()
            except OSError:
                continue
            for fp, d in ak_entries(text).items():
                cur[f"{user}:{fp}"] = d

    def new(k, v):
        r.alert("authkey", f"authkey:{k}", f"neuer SSH-Schlüssel für {k.split(':')[0]}: {v['comment'] or v['type']}"
                + ("" if v["forced"] else " (volle Shell)"))

    def chg(k, o, v):
        if o.get("forced") and not v.get("forced"):
            r.alert("authkey", f"authkey:{k}", f"SSH-Schlüssel {v['comment'] or k} jetzt ohne Einschränkung")
    diff_known(r, "authkeys", "authkey", cur, new, chg)


def check_files(r):
    cur = {p: file_sig(p) for p in watched_files()}

    def sev(p):
        return "🚨" if p in CRIT or p.startswith("/etc/sudoers") or p.endswith("/.ssh/rc") else "⚠️"

    def short(p):
        return p.replace(str(HOME), "~")

    def new(p, s):
        if s != "fehlt":
            r.alert("file", f"file:{p}", f"neue Datei {short(p)}", sev=sev(p))

    def chg(p, o, s):
        what = "gelöscht" if s == "fehlt" else ("angelegt" if o == "fehlt" else "geändert")
        r.alert("file", f"file:{p}", f"Datei {what}: {short(p)}", sev=sev(p))
    old, _ = diff_known(r, "files", "file", cur, new, chg, keep_gone=True)
    if r.baseline("files") and r.may_write("files"):
        for p in set(old) - set(cur):     # aus Glob verschwunden (z. B. cron.d-Datei gelöscht)
            r.alert("file", f"file:{p}", f"Datei entfernt: {short(p)}", sev="⚠️")
            core.drop_known(r.c, "file", p)
        r.c.commit()
    # Verzeichnis-Listen (systemd-Units, cron.*): neue Einträge melden
    dl = {d: dir_names(d) for d in DIRLISTS}

    def dl_chg(d, o, v):
        added = sorted(set(v) - set(o))
        if added:
            r.alert("file", f"dir:{d}", f"neu in {short(d)}: {', '.join(added[:4])}", sev="⚠️")
    diff_known(r, "dirs", "dirlist", dl, None, dl_chg)


def check_cron(r):
    rc, out, err = sh(["crontab", "-l"], 15)
    if rc != 0 and "no crontab" not in err:
        return
    tops = topdirs()
    cur = {hashlib.sha256(l.strip().encode()).hexdigest()[:16]: l.strip()[:300]
           for l in out.splitlines() if l.strip() and not l.lstrip().startswith("#")}

    def new(k, line):
        if SUSPICIOUS.search(line):
            r.alert("cron", f"cron:{k}", f"verdächtige crontab-Zeile: {line[:100]}")
        elif not cron_managed(line, tops):
            r.alert("cron", f"cron:{k}", f"neue crontab-Zeile: {line[:100]}", sev="⚠️")
    diff_known(r, "cron", "cron", cur, new)


def docker_containers():
    rc, out, _ = sh(["docker", "ps", "-aq"], 20)
    if rc != 0:
        return None
    ids = out.split()
    if not ids:
        return []
    rc, out, _ = sh(["docker", "inspect", *ids], 30)
    try:
        return json.loads(out) if rc == 0 else None
    except ValueError:
        return None


def check_docker(r):
    raw = docker_containers()
    if raw is None:
        return None
    tops = topdirs()
    facts = [container_facts(c, tops) for c in raw]
    old = core.known(r.c, "container")
    managed_images = {v["image"] for v in old.values() if v.get("managed")} | {f["image"] for f in facts if f["managed"]}
    cur = {}
    for f in facts:
        if f["image"] in managed_images:
            f["managed"] = True    # z. B. `docker run --rm lab-box:local` aus einem Repo-Job
        cur[f["name"]] = {k: f[k] for k in ("image", "managed", "risky")}

    def new(n, v):
        if v["risky"]:
            r.alert("docker", f"docker:{n}", f"neuer Container {n} ({v['image']}) mit {', '.join(v['risky'])}")
        elif not v["managed"]:
            r.alert("docker", f"docker:{n}", f"neuer Container {n} ({v['image']})", sev="⚠️")

    def chg(n, o, v):
        more = sorted(set(v["risky"]) - set(o.get("risky") or []))
        if more:
            r.alert("docker", f"docker:{n}", f"Container {n} jetzt mit {', '.join(more)}")
    diff_known(r, "docker", "container", cur, new, chg, keep_gone=True)
    return {p for f in facts if f["managed"] for p in f["ports"]}


def check_ports(r, managed_ports, peerapi=()):
    rc, out, _ = sh(["ss", "-Htln"], 15)
    if rc != 0:
        return
    cfg = r.cfg
    skip = set(cfg["known_ports"]) | {f"{cfg['honeypot_ip']}:{p}" for p in cfg["honeypot_ports"]}

    def wanted(a):
        addr, port = split_addr(a)
        if a in skip or f"{addr}:{port}" in skip or port in (managed_ports or set()):
            return False
        return not (port in set(peerapi) and core.ip_scope(addr) == "tailnet")   # Tailscale-PeerAPI (wechselt)
    cur = {a for a in parse_ss(out) if port_relevant(a) and wanted(a)}
    old = core.known(r.c, "port")
    if not r.baseline("ports"):
        for a in cur:
            core.put_known(r.c, "port", a, 1, r.now)
        r.c.commit()
        r.mark_base("ports")
        return
    pend = set(core.kv_get(r.c, "ports_pending", []) or [])
    new = cur - set(old)
    confirmed = new & pend          # zwei Läufe hintereinander offen -> kein kurzlebiger Port
    for a in sorted(confirmed):
        r.alert("port", f"port:{a}", f"neuer offener Port {a}", sev="⚠️")
    if not r.dry:
        for a in confirmed:
            core.put_known(r.c, "port", a, 1, r.now)
        r.c.commit()
        core.kv_set(r.c, "ports_pending", sorted(new - confirmed))


def run(r, peerapi=()):
    """Alle Host-Prüfungen. -> {check: status}"""
    st = {}
    entries, ok = read_journal(r)
    st["journal"] = "ok" if ok else "nicht lesbar (sudo bash ~/homelab/ops/tools/secreport-setup.sh)"
    homes = check_users(r)
    if ok:
        handle_journal(r, entries, homes)
    check_authkeys(r, homes)
    check_files(r)
    check_cron(r)
    mp = check_docker(r)
    st["docker"] = "ok" if mp is not None else "nicht lesbar"
    check_ports(r, mp, peerapi)
    return st
