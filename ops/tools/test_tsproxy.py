# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Tests für ops/tools/tsproxy.js (TCP-Weiterleitung) und ops/tools/ipbind-ensure.sh (Start nach Tailscale-IP).
Aufruf: python3 ops/tools/minitest.py ops/tools/test_tsproxy.py   (tsproxy-Teil braucht node, sonst übersprungen)"""
import functools
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

H = Path(__file__).resolve().parent
sys.path.insert(0, str(H))
from paramcase import cases  # noqa: E402

NODE = shutil.which("node")
IPB = H / "ipbind-ensure.sh"


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


# ---------------------------------------------------------------- parse(): alle Fälle in einem node-Aufruf
VALID = [
    ("3001=uptime-kuma:3001", [(3001, "uptime-kuma", 3001)]),
    (" 3001=uptime-kuma:3001 ", [(3001, "uptime-kuma", 3001)]),
    ("1=a:1", [(1, "a", 1)]),
    ("65535=a:65535", [(65535, "a", 65535)]),
    ("80=web:8080", [(80, "web", 8080)]),
    ("9998=svc_a:9998,6080=svc-b:6080", [(9998, "svc_a", 9998), (6080, "svc-b", 6080)]),
    ("9998=x:1, 6080=y:2 ,7000=z:3", [(9998, "x", 1), (6080, "y", 2), (7000, "z", 3)]),
    ("3001=127.0.0.1:3001", [(3001, "127.0.0.1", 3001)]),
    ("3001=host.docker.internal:3001", [(3001, "host.docker.internal", 3001)]),
    ("3001=A.B-C_D:1", [(3001, "A.B-C_D", 1)]),
    ("3001=kuma:3001,", [(3001, "kuma", 3001)]),
    (",3001=kuma:3001", [(3001, "kuma", 3001)]),
    ("3001=kuma:3001,,4000=b:4", [(3001, "kuma", 3001), (4000, "b", 4)]),
    ("", []),
    ("   ", []),
    (",", []),
    (" , , ", []),
    ("00080=a:00081", [(80, "a", 81)]),
]
INVALID = [
    "3001:uptime-kuma:3001", "3001=uptime-kuma", "=kuma:3001", "3001=:3001", "3001=kuma:", "kuma:3001",
    "3001=kuma:3001:1", "3001 = kuma:3001", "3001=ku ma:3001", "3001=kuma:30 01", "abc=kuma:3001",
    "3001=kuma:abc", "-1=kuma:3001", "3001=kuma:-1", "3001=kuma;rm -rf /:3001", "3001=$(id):3001",
    "3001=`id`:3001", "3001=kuma/x:3001", "3001=kuma\\x:3001", "3001=http://kuma:3001", "3001=[::1]:3001",
    "3001=kuma:3001 4000=b:4", "0=kuma:3001", "3001=kuma:0", "65536=kuma:1", "1=kuma:65536",
    "99999999=kuma:1", "3001=kuma:3001,oops", "3001=küma:3001", "3001=kuma:３００１", "３００１=kuma:3001",
    "3001==kuma:3001", "3001=kuma::3001", "3001=kuma:3001=", "3001=@kuma:3001", "3001=kuma%20:3001",
    "3001=kuma'x:3001", '3001=kuma"x:3001', "3001=kuma|x:3001", "3001=kuma&x:3001",
]


@functools.lru_cache(maxsize=None)
def parsed():
    """{spec: [[listen, host, port], ...] | "ERR"} für alle Fälle, ein node-Lauf."""
    specs = [s for s, _ in VALID] + INVALID
    code = ("const t=require(%s);const out={};for(const s of JSON.parse(process.argv[1])){"
            "try{out[s]=t.parse(s).map(r=>[r.listen,r.host,r.port]);}catch(e){out[s]='ERR';}}"
            "console.log(JSON.stringify(out));") % json.dumps(str(H / "tsproxy.js"))
    r = subprocess.run([NODE, "-e", code, json.dumps(specs)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


@cases("tsproxy_parse_valid", VALID)
def _valid(spec, want):
    if not NODE:
        raise unittest.SkipTest("node fehlt")
    assert parsed()[spec] == [list(x) for x in want], (spec, parsed()[spec])


@cases("tsproxy_parse_invalid", INVALID)
def _invalid(spec):
    if not NODE:
        raise unittest.SkipTest("node fehlt")
    assert parsed()[spec] == "ERR", (spec, parsed()[spec])


@cases("tsproxy_bad_env_exits_2", ["", " ", ",", "kaputt", "3001=kuma", "70000=kuma:1"])
def _bad_env(spec):
    if not NODE:
        raise unittest.SkipTest("node fehlt")
    r = subprocess.run([NODE, str(H / "tsproxy.js")], capture_output=True, text=True, timeout=10,
                       env={**os.environ, "TSPROXY": spec})
    assert r.returncode == 2, (spec, r.returncode, r.stderr)


@unittest.skipUnless(NODE, "node fehlt")
class TsProxy(unittest.TestCase):
    def test_forwards_both_directions_and_survives_dead_target(self):
        target, lport, dead = free_port(), free_port(), free_port()
        srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", target)); srv.listen()

        def echo():
            c, _ = srv.accept()
            data = b""
            while not data.endswith(b"\n"):
                data += c.recv(100)
            c.sendall(b"ok:" + data); c.close()
        threading.Thread(target=echo, daemon=True).start()
        p = subprocess.Popen([NODE, str(H / "tsproxy.js")], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env={**os.environ, "TSPROXY": f"{lport}=127.0.0.1:{target},{dead}=127.0.0.1:{free_port()}"})
        self.addCleanup(p.kill)
        c = None
        for _ in range(50):
            try:
                c = socket.create_connection(("127.0.0.1", lport), 1); break
            except OSError:
                time.sleep(0.1)
        self.assertIsNotNone(c)
        c.sendall(b"hallo\n"); c.settimeout(5)
        got = b""
        while True:
            b = c.recv(100)
            if not b:
                break
            got += b
        self.assertEqual(got, b"ok:hallo\n")          # Antwort komplett, Verbindung sauber zu
        d = socket.create_connection(("127.0.0.1", dead), 2); d.settimeout(5)
        self.assertEqual(d.recv(10), b"")              # Ziel aus -> Verbindung zu, Proxy lebt weiter
        self.assertIsNone(p.poll())
        srv.close()


# ---------------------------------------------------------------- ipbind-ensure.sh
TS_IP = "100.64.0.10"


def ipbind(ip_out, states, names, off=(), ip=TS_IP):
    """Lauf mit Attrappen für ip/docker. -> (returncode, stdout, docker-Aufrufe)"""
    d = Path(tempfile.mkdtemp())
    try:
        b = d / "bin"; b.mkdir()
        (b / "ip").write_text('#!/bin/sh\ncat "$FAKE_IP"\n')
        (b / "docker").write_text('#!/bin/sh\nif [ "$1" = inspect ]; then f="$FAKE_D/$4.st"; [ -f "$f" ] || exit 1; '
                                  'cat "$f"; else echo "$*" >> "$FAKE_D/calls"; echo "$3"; fi\n')
        for f in b.iterdir():
            f.chmod(0o755)
        (d / "ipout").write_text(ip_out)
        for n, s in states.items():
            (d / f"{n}.st").write_text(s + "\n")
        st = d / "state"; st.mkdir()
        for n in off:
            (st / f"{n}.aus").touch()
        env = dict(os.environ, PATH=f"{b}:{os.environ['PATH']}", FAKE_IP=str(d / "ipout"), FAKE_D=str(d),
                   IPBIND_STATE=str(st))
        r = subprocess.run(["bash", str(IPB), ip, *names], capture_output=True, text=True, env=env, timeout=10)
        calls = (d / "calls").read_text() if (d / "calls").exists() else ""
        return r.returncode, r.stdout, calls
    finally:
        shutil.rmtree(d, ignore_errors=True)


UP = f"    inet {TS_IP}/32 scope global tailscale0\n"
STATES = ["created", "exited", "dead", "running", "restarting", "paused", "removing"]
START = {"created", "exited", "dead"}


@cases("ipbind_state", [(s, off) for s in STATES for off in (False, True)])
def _state(state, off):
    rc, out, calls = ipbind(UP, {"px": state}, ["px"], off=("px",) if off else ())
    assert rc == 0
    want = "start px\n" if state in START and not off else ""
    assert calls == want, (state, off, calls)


@cases("ipbind_ip_must_match", [
    ("inet 192.168.1.20/24\n", False), ("inet 100.64.0.1/32\n", False), ("inet 100.64.0.100/32\n", False),
    ("inet 100.64.0.10/32\n", True), ("    inet 100.64.0.10/32 scope global tailscale0\n", True),
    ("inet 100x64x0x10/32\n", False), ("inet6 fd7a::10/128\n", False), ("", False),
    ("inet 1100.64.0.10/32\n", False),  # andere IP mit gleicher Endung
    ("inet 10.0.0.1/8\ninet 100.64.0.10/32\n", True),
])
def _ip(ip_out, starts):
    rc, out, calls = ipbind(ip_out, {"px": "exited"}, ["px"])
    assert rc == 0
    assert (calls == "start px\n") == starts, (ip_out, calls)


@cases("ipbind_bad_args", [(), ("100.64.0.10",), ("kaputt", "px"), ("100.64.0", "px"), ("1.2.3.4;id", "px"),
                           ("$(id)", "px"), ("100.64.0.10/32", "px"), ("::1", "px")])
def _args(*args):
    r = subprocess.run(["bash", str(IPB), *args], capture_output=True, text=True, timeout=10)
    assert r.returncode == 2, (args, r.returncode, r.stdout)


def test_ipbind_waits_and_logs_once():
    d = Path(tempfile.mkdtemp())
    try:
        b = d / "bin"; b.mkdir()
        (b / "ip").write_text("#!/bin/sh\necho 'inet 192.168.1.20/24'\n")
        (b / "docker").write_text("#!/bin/sh\necho \"$*\" >> \"$FAKE_D/calls\"\n")
        for f in b.iterdir():
            f.chmod(0o755)
        env = dict(os.environ, PATH=f"{b}:{os.environ['PATH']}", FAKE_D=str(d), IPBIND_STATE=str(d / "st"))
        outs = [subprocess.run(["bash", str(IPB), TS_IP, "px"], capture_output=True, text=True, env=env).stdout
                for _ in range(3)]
        assert "warte auf Tailscale-IP" in outs[0] and outs[1] == "" and outs[2] == ""
        assert not (d / "calls").exists()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_ipbind_several_containers():
    rc, out, calls = ipbind(UP, {"a": "exited", "b": "running", "c": "created", "e": "exited"},
                            ["a", "b", "c", "fehlt", "e"], off=("e",))
    assert rc == 0 and calls == "start a\nstart c\n"
