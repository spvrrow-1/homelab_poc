# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Parametrisierte Tests für ops/admin/agent.sh (SSH-Forced-Command): jede nicht erlaubte Eingabe endet mit Exit 2,
nichts davon wird ausgeführt. Läuft mit AGENT_DRY=1 und einer docker-Attrappe."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

H = Path(__file__).resolve().parent
sys.path.insert(0, str(H.parent / "tools"))
from paramcase import cases  # noqa: E402

A = str(H / "agent.sh")
TMP = Path(tempfile.mkdtemp())
CANARY = TMP / "canary"
BIN = TMP / "bin"
BIN.mkdir()
(BIN / "docker").write_text("#!/bin/sh\n[ \"$1\" = ps ] && printf 'adguard\\nuptime-kuma\\npi-base-tsproxy\\n'\nexit 0\n")
(BIN / "docker").chmod(0o755)


def sh(*args, env=None, stdin=""):
    e = dict(os.environ, AGENT_DRY="1", HOME=str(TMP / "home"), PATH=f"{BIN}:{os.environ['PATH']}", **(env or {}))
    p = subprocess.run(["bash", A, *args], capture_output=True, text=True, env=e, input=stdin, timeout=20)
    return p.returncode, p.stdout + p.stderr


PAYLOADS = [
    "foo;id", "foo; id", "foo&&id", "foo||id", "foo|id", "foo&", "$(id)", "`id`", "${IFS}id", "foo\nid", "foo\rid",
    "../etc/passwd", "/etc/passwd", "~root", "*", "?", "[a-z]", "{a,b}", "foo bar", "foo\tbar", "'foo'", '"foo"',
    "foo>x", "foo<x", "foo>>x", "-rf", "--help", "-v", "adguard;id", "adguard id", "adguard\nid", "adguard$(id)",
    "uptime-kuma`id`", "secbot;id", "adminbot|id", "", " ", "\\", "foo\\bar", "%2e%2e", "\x00", "ädguard",
    f"x;touch {CANARY}", f"$(touch {CANARY})", f"`touch {CANARY}`",
]


@cases("agent_reject_svc", [(cmd, p) for cmd in ("logs", "restart") for p in PAYLOADS])
def _svc(cmd, payload):
    if "\x00" in payload:
        payload = payload.replace("\x00", "")   # Nullbytes gehen nicht als Argument
    rc, out = sh(cmd, payload)
    assert rc == 2 and "nicht erlaubt" in out, (cmd, payload, rc, out)
    assert "DRY" not in out and not CANARY.exists()


@cases("agent_reject_ssh_original", [f"{cmd} {p}" for cmd in ("logs", "restart") for p in
                                      ("$(id)", "`id`", "foo;id", "a|b", "../x", f"$(touch {CANARY})",
                                       f";touch {CANARY}", "*")] +
       ["bash", "sh -c id", "id", "cat /etc/shadow", "rm -rf /", "sudo reboot", "scp -t /", "rsync --server",
        "status;id", "metrics x", "secscan x", "sentinel x", "sentinel ok", "sentinel ok abc", "sentinel ok 1;id",
        "sentinel ok 1 2", "sentinel ok 9999999999", "security-token x", "reboot;id"])
def _ssh(orig):
    rc, out = sh(env={"SSH_ORIGINAL_COMMAND": orig})
    if orig.startswith("reboot;"):
        assert rc == 2 or "DRY" not in out
    else:
        assert rc == 2 and "nicht erlaubt" in out, (orig, rc, out)
    assert not CANARY.exists()


@cases("agent_unknown_cmd", ["", "bash", "sh", "eval", "exec", "STATUS", "Status", "status2", "restart-all", "shutdown",
                             "halt", "docker", "pkill", "sudo", "cat", "-h", "--help", "logs;", "rm", "curl", "python3"])
def _unknown(cmd):
    rc, out = sh(cmd) if cmd else sh()
    assert rc == 2, (cmd, rc, out)


@cases("agent_allowed_svc", [(cmd, s) for cmd in ("restart",) for s in ("adguard", "uptime-kuma", "pi-base-tsproxy",
                                                                         "secbot", "adminbot")])
def _allowed(cmd, svc):
    rc, out = sh(cmd, svc)
    assert rc == 0 and "DRY" in out, (svc, out)


@cases("agent_unknown_but_wellformed_svc", ["gibtsnicht", "adguard2", "uptime", "kuma", "secbot2", "ADGUARD",
                                             "tsproxy", "a", "a.b", "a_b", "a-b"])
def _wellformed(svc):
    rc, out = sh("restart", svc)
    assert rc == 2 and "DRY" not in out


@cases("agent_sentinel_ok_id", [("1", 0), ("42", 0), ("123456789", 0), ("1234567890", 2), ("0x1", 2), ("-1", 2),
                                ("1.5", 2), ("", 2), ("1 ", 2), (" 1", 2), ("١", 2)])
def _sent(i, want):
    rc, out = sh("sentinel", "ok", i)
    assert rc == want, (i, rc, out)


@cases("agent_readonly_cmds_take_no_args", [(c, a) for c in ("metrics", "secscan", "security-token")
                                            for a in ("x", "--all", "$(id)")])
def _noargs(cmd, arg):
    rc, out = sh(cmd, arg)
    assert rc == 2 and "nicht erlaubt" in out


TOKEN_OK = "123456:" + "A" * 35
@cases("agent_security_token_format", [
    (f"{TOKEN_OK}\n", 0), (f"{TOKEN_OK}\n12\n", 0), ("12345:" + "A" * 35 + "\n", 2), ("123456:" + "A" * 29 + "\n", 2),
    ("123456:" + "A" * 34 + "!\n", 2), (f"{TOKEN_OK};id\n", 2), (f"{TOKEN_OK}\nabc\n", 2), (f"{TOKEN_OK}\n1;id\n", 2),
    ("\n", 2), ("", 2), (f" {TOKEN_OK}\n", 2), (f"{TOKEN_OK}\n1234567890\n", 2),
])
def _token(stdin, want):
    rc, out = sh("security-token", stdin=stdin)
    assert rc == want, (stdin, rc, out)
    assert TOKEN_OK not in out and not (TMP / "home/.config/homelab/bot-security.env").exists()
