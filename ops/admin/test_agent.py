# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
import os, subprocess
from pathlib import Path
A = str(Path(__file__).parent / "agent.sh")

def sh(*args, env=None):
    e = dict(os.environ, AGENT_DRY="1", **(env or {}))
    p = subprocess.run(["bash", A, *args], capture_output=True, text=True, env=e)
    return p.returncode, p.stdout + p.stderr

def test_status_has_fields():
    rc, out = sh("status")
    assert rc == 0
    for k in ("host", "temp", "last", "ram", "disk", "docker"):
        assert f"{k}:" in out

def test_restart_rejects_injection():
    rc, out = sh("restart", "foo;rm -rf /")
    assert rc == 2 and "nicht erlaubt" in out

def test_restart_requires_service():
    rc, out = sh("restart")
    assert rc == 2

def test_unknown_command():
    rc, out = sh("bash")
    assert rc == 2 and "nicht erlaubt" in out

def test_ssh_original_command_used():
    rc, out = sh(env={"SSH_ORIGINAL_COMMAND": "restart $(id)"})
    assert rc == 2 and "nicht erlaubt" in out

def test_restart_known_bot_dry():
    rc, out = sh("restart", "secbot")
    assert rc == 0 and "DRY" in out

def test_reboot_dry():
    rc, out = sh("reboot")
    assert rc == 0 and "DRY" in out

def test_admin_token_rejects_bad_format_and_never_echoes(tmp_path):
    e = dict(os.environ, AGENT_DRY="1", HOME=str(tmp_path))
    p = subprocess.run(["bash", A, "admin-token"], input="kein-token; rm -rf /\n", capture_output=True, text=True, env=e)
    assert p.returncode == 2 and "Token-Format" in p.stdout and "rm -rf" not in p.stdout
    assert not (tmp_path / ".config/homelab/bot-admin.env").exists()


def _fakebin(tmp_path):
    b = tmp_path / "bin"; b.mkdir()
    (b / "docker").write_text("#!/bin/sh\nprintf 'adguard|running|Up 1 hour (healthy)\\nuptime-kuma|running|Up 2 hours (unhealthy)\\n"
                              "old|exited|Exited (0) 3 days ago\\nbad;name|running|Up\\n'\n")
    (b / "vcgencmd").write_text("#!/bin/sh\ncase \"$1\" in measure_temp) echo \"temp=55.5'C\";; get_throttled) echo throttled=0x50000;; esac\n")
    for f in b.iterdir(): f.chmod(0o755)
    return str(b)

def test_metrics_json(tmp_path):
    import json
    rc, out = sh("metrics", env={"PATH": _fakebin(tmp_path) + ":" + os.environ["PATH"]})
    assert rc == 0
    m = json.loads(out.strip().splitlines()[-1])
    for k in ("host", "temp", "throttled", "load", "ncpu", "cpu", "ram", "disk", "uptime", "containers", "bots"):
        assert k in m
    assert m["throttled"] == "0x50000" and isinstance(m["temp"], float)
    assert len(m["load"]) == 3 and len(m["cpu"]) == 2 and m["cpu"][1] >= m["cpu"][0]
    assert m["ram"][1] > 0 and 0 <= m["disk"][2] <= 100
    assert {"n": "adguard", "s": "healthy"} in m["containers"] and {"n": "uptime-kuma", "s": "unhealthy"} in m["containers"]
    assert {"n": "old", "s": "exited"} in m["containers"] and all(";" not in c["n"] for c in m["containers"])

def test_metrics_via_ssh_and_no_args():
    rc, out = sh(env={"SSH_ORIGINAL_COMMAND": "metrics"})
    assert rc == 0 and out.strip().startswith("{")
    rc, out = sh(env={"SSH_ORIGINAL_COMMAND": "metrics ; id"})
    assert rc == 2 and "nicht erlaubt" in out

def test_secscan_dry_and_no_args():
    rc, out = sh("secscan")
    assert rc == 0 and "DRY: python3" in out and out.strip().endswith("security/report/scan.py quick")
    rc, out = sh(env={"SSH_ORIGINAL_COMMAND": "secscan --full"})
    assert rc == 2 and "nicht erlaubt" in out
    rc, out = sh(env={"SSH_ORIGINAL_COMMAND": "secscan;id"})
    assert rc == 2

