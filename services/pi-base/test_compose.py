# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Statische Prüfung der Compose-Dateien (ohne Docker, ohne YAML-Bibliothek): nichts wird an allen Interfaces
veröffentlicht, Kuma nur über tsproxy an der Tailscale-IP, kein Docker-Socket, Lab-Images fest."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ops/tools"))
from paramcase import cases  # noqa: E402

FILES = [ROOT / "services/pi-base/docker-compose.yml", ROOT / "lab/docker-compose.yml"]


def services(path):
    """{name: Textblock} der Einträge unter `services:` (Einrückung 2)."""
    out, cur, inside = {}, None, False
    for line in path.read_text().splitlines():
        if re.match(r"^\S", line):
            inside = line.startswith("services:")
            cur = None
            continue
        m = re.match(r"^  ([A-Za-z0-9_.-]+):\s*$", line)
        if inside and m:
            cur = m.group(1)
            out[cur] = ""
        elif inside and cur:
            out[cur] += line + "\n"
    return out


def ports(block):
    """Veröffentlichte Ports eines Dienstes (Liste in [] oder als - Zeilen)."""
    res = []
    lines = block.splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"^\s+ports:\s*\[(.*)\]", line)
        if m:
            res += [p.strip().strip("\"'") for p in m.group(1).split(",") if p.strip()]
        elif re.match(r"^\s+ports:\s*$", line):
            for nxt in lines[i + 1:]:
                m2 = re.match(r"^\s+-\s*(.+?)\s*(#.*)?$", nxt)
                if not m2:
                    break
                res.append(m2.group(1).strip("\"'"))
    return res


ALL = [(f, n, b) for f in FILES for n, b in services(f).items()]


def test_compose_services_found():
    names = {n for _, n, _ in ALL}
    assert {"uptime-kuma", "tsproxy", "adguard", "juice-shop", "dvwa", "dvwa-db", "box"} <= names, names


@cases("compose_ports_bound_to_variable_ip", [(f.parent.name, n, b) for f, n, b in ALL])
def _bound(folder, name, block):
    for p in ports(block):
        assert re.match(r"^\$\{[A-Z_]+:\?[^}]*\}:\d+:\d+$", p), (folder, name, p)


@cases("compose_no_docker_socket", [(f.parent.name, n, b) for f, n, b in ALL])
def _sock(folder, name, block):
    assert "docker.sock" not in block, (folder, name)


@cases("compose_no_privileged", [(f.parent.name, n, b) for f, n, b in ALL])
def _priv(folder, name, block):
    assert "privileged: true" not in block and "SYS_ADMIN" not in block and "pid: host" not in block, (folder, name)


def test_compose_kuma_has_no_published_port():
    b = services(FILES[0])["uptime-kuma"]
    assert ports(b) == [] and not re.search(r"^\s+ports:", b, re.M)


def test_compose_tsproxy_only_on_tailscale_ip():
    b = services(FILES[0])["tsproxy"]
    assert ports(b) == ["${PI_BASE_TS_IP:?PI_BASE_TS_IP fehlt in ~/pi-base/.env}:3001:3001"]
    assert "TSPROXY=3001=uptime-kuma:3001" in b
    assert re.search(r"ops/tools/tsproxy\.js:/tsproxy\.js:ro$", b, re.M)
    assert "no-new-privileges:true" in b


@cases("compose_lab_images_pinned", [n for n, b in services(FILES[1]).items() if "image:" in b and "build:" not in b])
def _pinned(name):
    b = services(FILES[1])[name]
    img = re.search(r"image:\s*(\S+)", b).group(1)
    assert "@sha256:" in img or re.search(r":v?[0-9][\w.-]*$", img), (name, img)
    assert not img.endswith(":latest")


@cases("compose_lab_no_restart", list(services(FILES[1])))
def _norestart(name):
    text = FILES[1].read_text()
    assert 'restart: "no"' in text and "<<: *base" in services(FILES[1])[name], name


@cases("compose_ports_parser", [
    ('    ports: ["3001:3001"]\n', ["3001:3001"]),
    ('    ports: ["${X:?x}:1:1", "${Y:?y}:2:2"]\n', ["${X:?x}:1:1", "${Y:?y}:2:2"]),
    ('    ports:\n      - "${X:?x}:2222:22"   # nur TS\n    volumes:\n      - a:/b\n', ["${X:?x}:2222:22"]),
    ("    image: x\n", []),
])
def _parser(block, want):
    assert ports(block) == want


@cases("compose_rule_rejects", ["3001:3001", "0.0.0.0:3001:3001", "${PI_BASE_TS_IP}:3001:3001",
                                "${PI_BASE_TS_IP:-}:3001:3001", "100.64.0.10:3001:3001", "3001"])
def _rejects(p):
    assert not re.match(r"^\$\{[A-Z_]+:\?[^}]*\}:\d+:\d+$", p)
