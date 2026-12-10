# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Parametrisierte Tests für ops/sync/verify-main.sh (Signaturprüfung vor dem Einspielen von main).
Ohne Netz: eigener Testschlüssel als Pin. Braucht git und gpg, sonst übersprungen.
Aufruf: python3 ops/tools/minitest.py ops/sync/test_verify_main.py   (Ablauf mit Sync: bash ops/sync/test_verify.sh)"""
import atexit
import functools
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

H = Path(__file__).resolve().parent
sys.path.insert(0, str(H.parent / "tools"))
from paramcase import cases  # noqa: E402

GPG = shutil.which("gpg")
# eigene Git-Konfiguration des Rechners (z. B. gpg.format=ssh, commit.gpgsign) darf die Tests nicht beeinflussen
os.environ.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
WEBFLOW = "968479A1AFF927E37D1A566BB5690EEEBB952194"


def need_gpg():
    if not GPG:
        raise unittest.SkipTest("gpg fehlt")


def sh(*a, env=None, cwd=None):
    r = subprocess.run(list(a), capture_output=True, text=True, env=env, cwd=cwd, timeout=60)
    assert r.returncode == 0, (a, r.stderr)
    return r.stdout.strip()


@functools.lru_cache(maxsize=None)
def world():
    """Einmal je Lauf: Schlüssel pin/other, Repo mit Commits none/pin/other/pin+other-Unterschlüssel."""
    t = Path(tempfile.mkdtemp())

    def cleanup():
        for k in ("pin", "other", "ring"):
            subprocess.run(["gpgconf", "--homedir", str(t / k), "--kill", "all"], capture_output=True)
        shutil.rmtree(t, ignore_errors=True)
    atexit.register(cleanup)
    fpr = {}
    for k in ("pin", "other"):
        (t / k).mkdir(mode=0o700)
        e = dict(os.environ, GNUPGHOME=str(t / k))
        sh(GPG, "--batch", "-q", "--passphrase", "", "--quick-gen-key", f"{k} <{k}@example.invalid>", "ed25519",
           "sign", "never", env=e)
        out = sh(GPG, "--batch", "--with-colons", "-K", env=e)
        fpr[k] = next(line.split(":")[9] for line in out.splitlines() if line.startswith("fpr"))
    (t / "pin.asc").write_text(sh(GPG, "--batch", "--armor", "--export", fpr["pin"],
                                  env=dict(os.environ, GNUPGHOME=str(t / "pin"))))
    (t / "other.asc").write_text(sh(GPG, "--batch", "--armor", "--export", fpr["other"],
                                    env=dict(os.environ, GNUPGHOME=str(t / "other"))))
    repo = t / "repo"
    sh("git", "init", "-q", "-b", "main", str(repo))
    commits = {}
    for name, key in (("none", None), ("pin", "pin"), ("other", "other")):
        (repo / f"{name}.txt").write_text(name)
        sh("git", "-C", str(repo), "add", "-A")
        g = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "gpg.program=gpg",
             "-c", "gpg.format=openpgp", "-c", "commit.gpgsign=false"]
        if key:
            sh(*g, "-c", f"user.signingkey={fpr[key]}", "commit", "-q", "-S", "-m", name,
               env=dict(os.environ, GNUPGHOME=str(t / key)))
        else:
            sh(*g, "commit", "-q", "-m", name)
        commits[name] = sh("git", "-C", str(repo), "rev-parse", "HEAD")
    return t, fpr, commits


def verify(commit, pins, ring_has=(), repo_copy="pin", extra_env=None):
    """verify-main.sh in einer Kopie von ops/sync (Repo-Kopie des Schlüssels = repo_copy). -> (rc, Zeile)"""
    t, fpr, commits = world()
    d = Path(tempfile.mkdtemp(dir=t))
    (d / "sync").mkdir()
    shutil.copy(H / "verify-main.sh", d / "sync/verify-main.sh")
    if repo_copy:
        shutil.copy(t / f"{repo_copy}.asc", d / "sync/github-web-flow.asc")
    ring = d / "ring"
    ring.mkdir(mode=0o700)
    for k in ring_has:
        subprocess.run([GPG, "--batch", "-q", "--import", str(t / f"{k}.asc")], env=dict(os.environ, GNUPGHOME=str(ring)),
                       capture_output=True)
    env = dict(os.environ, HOMELAB_GNUPGHOME=str(ring), HOMELAB_WEBFLOW_URL="",
               HOMELAB_VERIFY_PINS=" ".join(fpr.get(p, p) for p in pins), **(extra_env or {}))
    r = subprocess.run(["bash", str(d / "sync/verify-main.sh"), commits.get(commit, commit)], capture_output=True,
                       text=True, env=env, cwd=t / "repo", timeout=60)
    subprocess.run(["gpgconf", "--homedir", str(ring), "--kill", "all"], capture_output=True)
    return r.returncode, r.stdout.strip()


# (commit, pins, ring_has, repo_copy) -> erwarteter Exit
MATRIX = []
for _commit in ("none", "pin", "other"):
    for _pins in (["pin"], ["other"], ["pin", "other"], ["other", "pin"], [WEBFLOW, "pin"]):
        for _ring, _copy in (((), "pin"), (("pin",), None), (("pin", "other"), None), (("other",), "pin")):
            # Repo-Kopie wird nur importiert, wenn noch kein gepinnter Schlüssel im Schlüsselbund ist
            avail = set(_ring) if set(_ring) & set(_pins) else set(_ring) | {_copy}
            if not avail & set(_pins):
                want = 2              # kein gepinnter Schlüssel verfügbar -> Prüfung nicht möglich
            elif _commit == "none":
                want = 1
            elif _commit in _pins and _commit in avail:
                want = 0
            else:
                want = 1
            MATRIX.append((_commit, tuple(_pins), _ring, _copy, want))


@cases("verify_matrix", MATRIX)
def _matrix(commit, pins, ring, copy, want):
    need_gpg()
    rc, line = verify(commit, list(pins), ring, copy)
    assert rc == want, (commit, pins, ring, copy, rc, line)
    if want == 0:
        assert line.startswith("ok (Schlüssel ")
    if commit == "none" and want == 1:
        assert line == "unsigniert"


@cases("verify_bad_pins", ["", "abc", "968479A1AFF927E37D1A566BB5690EEEBB95219", "968479a1aff927e37d1a566bb5690eeebb952194",
                           "4AEE18F83AFDEB23", "G68479A1AFF927E37D1A566BB5690EEEBB952194",
                           "968479A1AFF927E37D1A566BB5690EEEBB9521940", "$(id)", "../../etc/passwd",
                           "968479A1AFF927E37D1A566BB5690EEEBB952194;id"])
def _bad_pin(pin):
    need_gpg()
    rc, line = verify("pin", [pin] if pin else [], ("pin",), None)
    if pin == "":
        # leer -> Standard-Pin (GitHub web-flow) greift, Testschlüssel ist dann fremd
        assert rc in (1, 2), (rc, line)
    else:
        assert rc == 2 and "Fingerprint" in line, (pin, rc, line)


@cases("verify_unknown_commit", ["0" * 40, "deadbeef", "main~99", "kein-commit"])
def _unknown(c):
    need_gpg()
    rc, line = verify(c, ["pin"], ("pin",), None)
    assert rc == 2 and "unbekannt" in line, (c, rc, line)


def test_verify_no_commit_arg():
    r = subprocess.run(["bash", str(H / "verify-main.sh")], capture_output=True, text=True)
    assert r.returncode == 2 and "kein Commit" in r.stdout


def test_verify_without_gpg_is_rc2():
    need_gpg()
    t, fpr, commits = world()
    nb = Path(tempfile.mkdtemp(dir=t))
    for b in ("bash", "git", "sed", "awk", "grep", "mkdir", "chmod", "dirname", "mktemp", "rm", "cat", "printf"):
        p = shutil.which(b)
        if p:
            os.symlink(p, nb / b)
    r = subprocess.run(["bash", str(H / "verify-main.sh"), commits["pin"]], capture_output=True, text=True,
                       cwd=t / "repo", env=dict(os.environ, PATH=str(nb), HOMELAB_GNUPGHOME=str(nb / "ring")))
    assert r.returncode == 2 and "gpg fehlt" in r.stdout


def test_verify_default_pin_is_github_web_flow():
    text = (H / "verify-main.sh").read_text()
    assert WEBFLOW in text
    need_gpg()
    out = subprocess.run([GPG, "--show-keys", "--with-colons", str(H / "github-web-flow.asc")], capture_output=True,
                         text=True).stdout
    assert f"fpr:::::::::{WEBFLOW}:" in out
