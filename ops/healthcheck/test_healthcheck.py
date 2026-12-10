# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Parametrisierte Tests für ops/healthcheck/hc.sh (ohne Netz, ohne Docker; Attrappen für curl und docker).
Aufruf: python3 ops/tools/minitest.py ops/healthcheck/test_healthcheck.py   (Abläufe: bash ops/healthcheck/test_hc.sh)"""
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

H = Path(__file__).resolve().parent
sys.path.insert(0, str(H.parent / "tools"))
from paramcase import cases  # noqa: E402

URL = "https://hc-ping.com/00000000-0000-4000-8000-000000000000"


def disk_used():
    out = subprocess.run(["df", "-P", "/"], capture_output=True, text=True).stdout.splitlines()[1].split()
    return int(out[4].rstrip("%"))


class Env:
    def __init__(self, host="pi-base", url=URL, fetch_min=0, sentinel_min=0, docker=True, df_limit=None):
        self.d = Path(tempfile.mkdtemp())
        self.host, self.df_limit = host, df_limit
        for p in ("bin", "conf", "st", "repo/.git", "sentinel"):
            (self.d / p).mkdir(parents=True)
        (self.d / "bin/curl").write_text(f'#!/bin/sh\necho "ARGS: $*" >> "{self.d}/curl.args"\n'
                                         f'cat >> "{self.d}/curl.cfg"\necho --- >> "{self.d}/curl.cfg"\nexit 0\n')
        (self.d / "bin/docker").write_text("#!/bin/sh\nexit %d\n" % (0 if docker else 1))
        for f in (self.d / "bin").iterdir():
            f.chmod(0o755)
        if url is not None:
            (self.d / f"conf/hc-{host}.env").write_text(f"HC_PING_URL={url}\n")
        if fetch_min is not None:
            fh = self.d / "repo/.git/FETCH_HEAD"
            fh.touch()
            t = time.time() - fetch_min * 60 - 5
            os.utime(fh, (t, t))
        if sentinel_min is not None:
            c = sqlite3.connect(self.d / "sentinel/sentinel.db")
            c.execute("create table kv(k text primary key, v text)")
            c.execute("insert into kv values(?,?)", ("last_run", json.dumps(int(time.time() - sentinel_min * 60 - 5))))
            c.commit()
            c.close()

    def run(self, *args):
        env = dict(os.environ, HC_HOST=self.host, HC_CONF=str(self.d / "conf"), HC_STATE=str(self.d / "st"),
                   HC_REPO=str(self.d / "repo"), SENTINEL_DATA=str(self.d / "sentinel"),
                   HC_CURL=str(self.d / "bin/curl"), HC_DOCKER=str(self.d / "bin/docker"))
        if self.df_limit is not None:
            env["HC_DF_LIMIT"] = str(self.df_limit)
        r = subprocess.run(["bash", str(H / "hc.sh"), *args], capture_output=True, text=True, env=env, timeout=30)
        return r.returncode, r.stdout

    def cfg(self):
        p = self.d / "curl.cfg"
        return p.read_text() if p.exists() else ""

    def args(self):
        p = self.d / "curl.args"
        return p.read_text() if p.exists() else ""

    def close(self):
        shutil.rmtree(self.d, ignore_errors=True)


def pinged(e):
    return f'url = "{URL}"\n' in e.cfg()


@cases("hc_sync_age", [(h, m) for h in ("pi-base", "pi-services") for m in (0, 1, 5, 10, 14, 16, 20, 60, 1440, None)])
def _sync(host, minutes):
    e = Env(host=host, fetch_min=minutes)
    try:
        rc, out = e.run()
        assert rc == 0
        ok = minutes is not None and minutes <= 15
        assert pinged(e) is ok, (host, minutes, out)
        if not ok:
            assert "sync: letzter Abruf vor" in out
    finally:
        e.close()


@cases("hc_sentinel_age", [(m, h) for m in (0, 2, 5, 9, 11, 15, 60, None) for h in ("pi-base", "pi-services")])
def _sentinel(minutes, host):
    e = Env(host=host, sentinel_min=minutes)
    try:
        rc, out = e.run()
        ok = host != "pi-base" or (minutes is not None and minutes <= 10)
        assert rc == 0 and pinged(e) is ok, (minutes, host, out)
    finally:
        e.close()


@cases("hc_docker", [(h, up) for h in ("pi-base", "pi-services") for up in (True, False)])
def _docker(host, up):
    e = Env(host=host, docker=up)
    try:
        rc, out = e.run()
        assert pinged(e) is up
        assert ("docker antwortet nicht" in out) is (not up)
    finally:
        e.close()


@cases("hc_disk_limit", [(off, h) for off in (-50, -1, 0, 1, 2, 50) for h in ("pi-base", "pi-services")])
def _disk(off, host):
    u = disk_used()
    limit = max(0, u + off)
    e = Env(host=host, df_limit=limit)
    try:
        rc, out = e.run()
        ok = u < limit
        assert pinged(e) is ok, (u, limit, out)
        assert ("disk: /" in out) is (not ok)
    finally:
        e.close()


@cases("hc_no_url_does_nothing", [(h, f, d) for h in ("pi-base", "pi-services") for f in (0, 60) for d in (True, False)])
def _nourl(host, fetch, docker):
    e = Env(host=host, url=None, fetch_min=fetch, docker=docker)
    try:
        rc, out = e.run()
        assert rc == 0 and out == "" and e.cfg() == ""
    finally:
        e.close()


@cases("hc_url_never_on_cmdline_or_output", [(h, red) for h in ("pi-base", "pi-services") for red in range(5)])
def _secret(host, red_runs):
    e = Env(host=host, docker=red_runs == 0)
    try:
        outs = [e.run()[1] for _ in range(max(1, red_runs))]
        outs.append(e.run("--dry")[1])
        assert URL not in "".join(outs)
        assert "hc-ping" not in e.args()
    finally:
        e.close()


@cases("hc_fail_once_after_three", [1, 2, 3, 4, 6, 10])
def _fail(runs):
    e = Env(docker=False)
    try:
        for _ in range(runs):
            e.run()
        n = e.cfg().count(f'url = "{URL}/fail"')
        assert n == (1 if runs >= 3 else 0), (runs, e.cfg())
    finally:
        e.close()


@cases("hc_ping_body_names_host", ["pi-base", "pi-services"])
def _body(host):
    e = Env(host=host)
    try:
        e.run()
        assert f'data-binary = "{host} ok"' in e.cfg()
    finally:
        e.close()


@cases("hc_url_with_quotes_is_escaped", ['https://hc-ping.com/a"b', "https://hc-ping.com/a\\b"])
def _escape(url):
    e = Env(url=url)
    try:
        e.run()
        cfg = e.cfg()
        assert cfg.startswith('url = "') and '"\ndata-binary' in cfg
        assert cfg.splitlines()[0].count('"') - cfg.splitlines()[0].count('\\"') == 2
    finally:
        e.close()


@cases("hc_dry_reports", [(u, d) for u in (URL, None) for d in (True, False)])
def _dry(url, docker):
    e = Env(url=url, docker=docker)
    try:
        rc, out = e.run("--dry")
        assert rc == 0 and e.cfg() == ""
        assert ("ok (Ping-URL hinterlegt)" in out) is (url is not None)
        assert ("Kernchecks: ok" in out) is docker
    finally:
        e.close()
