# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Tests für ops/backup/offsite.py (ohne Netz): python3 ops/tools/minitest.py ops/backup/test_offsite.py"""
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))
import offsite  # noqa: E402

KID, KEY = "000fakeKeyIdForTests0002", "K000NotARealKey"


def auth_v4(buckets=(("b1", "example-backup"),), caps=("listBuckets", "listFiles", "readFiles", "writeFiles",
                                                   "deleteFiles"), s3="https://s3.eu-central-003.backblazeb2.com"):
    return {"accountId": "acc", "authorizationToken": "tok", "apiInfo": {"storageApi": {
        "apiUrl": "https://api003.backblazeb2.com", "s3ApiUrl": s3,
        "allowed": {"buckets": [dict(id=i, name=n) for i, n in buckets] if buckets is not None else None,
                    "capabilities": list(caps), "namePrefix": None}}}}


def auth_v3():
    return {"accountId": "acc", "authorizationToken": "tok", "apiInfo": {"storageApi": {
        "apiUrl": "https://api003.backblazeb2.com", "s3ApiUrl": "https://s3.eu-central-003.backblazeb2.com",
        "bucketId": "b1", "bucketName": "example-backup",
        "capabilities": ["listBuckets", "listFiles", "readFiles", "writeFiles", "deleteFiles"]}}}


LIFECYCLE = [{"daysFromHidingToDeleting": 1, "daysFromUploadingToHiding": None, "fileNamePrefix": ""}]


class B2Check(unittest.TestCase):
    def fake(self, auth, auth_code=200, bucket_type="allPrivate", rules=LIFECYCLE, list_code=200, v4=True):
        calls = []

        def req(url, headers=None, body=None, timeout=20):
            calls.append((url, headers, body))
            if url.endswith("/b2api/v4/b2_authorize_account") and not v4:
                return 404, {}
            if "authorize" in url:
                return auth_code, auth if auth_code == 200 else {"code": "unauthorized"}
            if "list_buckets" in url:
                return list_code, {"buckets": [{"bucketName": "example-backup", "bucketType": bucket_type,
                                                "lifecycleRules": rules}]}
            raise AssertionError(url)
        old = offsite._req
        offsite._req = req
        self.addCleanup(setattr, offsite, "_req", old)
        return calls

    def test_ok_v4(self):
        calls = self.fake(auth_v4())
        r = offsite.b2check(KID, KEY)
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["bucket"], "example-backup")
        self.assertEqual(r["endpoint"], "https://s3.eu-central-003.backblazeb2.com")
        self.assertEqual(r["region"], "eu-central-003")
        self.assertTrue(r["private"] and r["lifecycle"])
        self.assertEqual(r["warnings"], [])
        self.assertNotIn(KEY, json.dumps(r))
        self.assertNotIn(KID, json.dumps(r))
        self.assertTrue(calls[0][1]["Authorization"].startswith("Basic "))
        self.assertIn("/b2api/v4/b2_list_buckets", calls[1][0])

    def test_ok_v3_format(self):
        self.fake(auth_v3(), v4=False)
        r = offsite.b2check(KID, KEY)
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["bucket"], "example-backup")

    def test_abgelehnt(self):
        self.fake(auth_v4(), auth_code=401)
        r = offsite.b2check(KID, KEY)
        self.assertFalse(r["ok"])
        self.assertIn("abgelehnt", r["error"])

    def test_key_fuer_alle_buckets(self):
        self.fake(auth_v4(buckets=None))
        r = offsite.b2check(KID, KEY)
        self.assertFalse(r["ok"])
        self.assertIn("ALLE Buckets", r["error"])

    def test_zwei_buckets(self):
        self.fake(auth_v4(buckets=(("a", "x"), ("b", "y"))))
        self.assertIn("2 Buckets", offsite.b2check(KID, KEY)["error"])

    def test_nur_lesen(self):
        self.fake(auth_v4(caps=("listBuckets", "listFiles", "readFiles")))
        r = offsite.b2check(KID, KEY)
        self.assertFalse(r["ok"])
        self.assertIn("writeFiles", r["error"])
        self.assertIn("deleteFiles", r["error"])

    def test_oeffentlich(self):
        self.fake(auth_v4(), bucket_type="allPublic")
        r = offsite.b2check(KID, KEY)
        self.assertFalse(r["ok"])
        self.assertIn("nicht privat", r["error"])

    def test_ohne_lifecycle_warnung(self):
        self.fake(auth_v4(), rules=[])
        r = offsite.b2check(KID, KEY)
        self.assertTrue(r["ok"])
        self.assertFalse(r["lifecycle"])
        self.assertTrue(any("Keep only the last version" in w for w in r["warnings"]))

    def test_list_buckets_nicht_erlaubt(self):
        self.fake(auth_v4(), list_code=401)
        r = offsite.b2check(KID, KEY)
        self.assertTrue(r["ok"])
        self.assertIsNone(r["private"])
        self.assertTrue(any("nicht prüfbar" in w for w in r["warnings"]))

    def test_region_ausserhalb_eu(self):
        self.fake(auth_v4(s3="https://s3.us-west-004.backblazeb2.com"))
        r = offsite.b2check(KID, KEY)
        self.assertTrue(r["ok"])
        self.assertTrue(any("us-west-004" in w for w in r["warnings"]))


class Ausgaben(unittest.TestCase):
    def test_summary(self):
        f = Path(tempfile.mkdtemp()) / "out.json"
        f.write_text('{"message_type":"status"}\nkein json\n{"message_type":"summary","files_new":2,"files_changed":1,'
                     '"data_added":1572864,"total_files_processed":10,"total_bytes_processed":2048,'
                     '"snapshot_id":"abcdef0123456789"}\n')
        s = offsite.summary(f)
        self.assertEqual(s, dict(id="abcdef01", added="1,5 MB", files=3, total=10, bytes="2,0 KB"))
        f.write_text("Fatal: x\n")
        self.assertIsNone(offsite.summary(f))

    def test_latest(self):
        snaps = [dict(id="a" * 64, short_id="aaaaaaaa", time="2026-12-06T04:15:01.1+01:00", paths=["/x"]),
                 dict(id="b" * 64, short_id="bbbbbbbb", time="2026-12-13T04:15:01.1+01:00", paths=["/y", "/z"])]
        self.assertEqual(offsite.latest(snaps), dict(id="bbbbbbbb", time="2026-12-13T04:15", paths=["/y", "/z"]))
        self.assertIsNone(offsite.latest([]))

    def test_scrub(self):
        env = {"SCRUB_1": KID, "SCRUB_2": KEY, "SCRUB_3": "", "SCRUB_4": "ab"}
        t = f"Fatal: key {KID} secret {KEY} ab"
        self.assertEqual(offsite.scrub(t, env), "Fatal: key *** secret *** ab")

    def test_status(self):
        d = Path(tempfile.mkdtemp())
        old = offsite.DATA, offsite.STATE
        offsite.DATA, offsite.STATE = d, d / "offsite.json"
        try:
            self.assertEqual(offsite.status(), "Offsite: noch kein Lauf")
            offsite.record(None, "nicht eingerichtet (b2)")
            self.assertIn("inaktiv", offsite.status())
            offsite.record(True, "Snapshot x")
            self.assertIn("OK – Snapshot x", offsite.status())
            j = json.loads(offsite.STATE.read_text())
            j["epoch"] = time.time() - 9 * 86400
            offsite.STATE.write_text(json.dumps(j))
            self.assertIn("FEHLER: letzter Lauf vor 9 Tagen", offsite.status())
        finally:
            offsite.DATA, offsite.STATE = old


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------- parametrisiert
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from paramcase import cases  # noqa: E402
import itertools  # noqa: E402


@cases("offsite_human", [
    (0, "0 B"), (None, "0 B"), (1, "1 B"), (512, "512 B"), (1023, "1023 B"), (1024, "1,0 KB"), (1536, "1,5 KB"),
    (10 * 1024, "10,0 KB"), (1024 ** 2 - 1, "1024,0 KB"), (1024 ** 2, "1,0 MB"), (1310720, "1,2 MB"),
    (1572864, "1,5 MB"), (5 * 1024 ** 2, "5,0 MB"), (1023 * 1024 ** 2, "1023,0 MB"), (1024 ** 3, "1,0 GB"),
    (int(2.5 * 1024 ** 3), "2,5 GB"), (1024 ** 4, "1024,0 GB"), (5 * 1024 ** 4, "5120,0 GB"), ("2048", "2,0 KB"),
    (0.4, "0 B"), (100.0, "100 B"),
])
def _human(n, want):
    assert offsite.human(n) == want, (n, offsite.human(n))


SECRETS = ["000fakeKeyIdForTests0002", "K000NotARealKey", "pass/with+special=chars", "a.b*c?d", "x" * 64,
           "äöüß-umlaut", "with space inside", "back\\slash", "$(not-run)", "line"]


@cases("offsite_scrub_removes", [(s, pos) for s in SECRETS for pos in ("start", "middle", "end", "twice")])
def _scrub(secret, pos):
    t = {"start": f"{secret} x", "middle": f"Fatal: {secret} denied", "end": f"key={secret}",
         "twice": f"{secret}/{secret}"}[pos]
    out = offsite.scrub(t, {"SCRUB_1": secret})
    assert secret not in out and "***" in out, out


@cases("offsite_scrub_keeps_short_or_empty", ["", "a", "ab", "abc"])
def _scrub_short(s):
    t = f"Fatal: abc def {s}"
    assert offsite.scrub(t, {"SCRUB_1": s}) == t


@cases("offsite_scrub_all_slots", list(range(1, 10)))
def _scrub_slot(i):
    assert offsite.scrub("vorher GEHEIMWERT nachher", {f"SCRUB_{i}": "GEHEIMWERT"}) == "vorher *** nachher"


def test_offsite_scrub_slot_10_is_not_used():
    assert offsite.scrub("GEHEIMWERT", {"SCRUB_10": "GEHEIMWERT"}) == "GEHEIMWERT"


ALLCAPS = ("listBuckets",) + offsite.NEED_CAPS
SUBSETS = [c for k in range(len(offsite.NEED_CAPS) + 1) for c in itertools.combinations(offsite.NEED_CAPS, k)]


class _Fake:
    """Ersetzt offsite._req für b2check: Antworten je Endpunkt."""
    def __init__(self, auth, auth_code=200, bucket_type="allPrivate", rules=LIFECYCLE, list_code=200, v4=True):
        self.a = (auth, auth_code, bucket_type, rules, list_code, v4)
        self.calls = []

    def __call__(self, url, headers=None, body=None, timeout=20):
        auth, auth_code, bucket_type, rules, list_code, v4 = self.a
        self.calls.append((url, headers, body))
        if url.endswith("/b2api/v4/b2_authorize_account") and not v4:
            return 404, {}
        if "authorize" in url:
            return auth_code, auth if auth_code == 200 else {"code": "unauthorized"}
        if "list_buckets" in url:
            return list_code, {"buckets": [{"bucketName": "example-backup", "bucketType": bucket_type,
                                            "lifecycleRules": rules}]}
        raise AssertionError(url)


def b2run(fake):
    old = offsite._req
    offsite._req = fake
    try:
        return offsite.b2check(KID, KEY)
    finally:
        offsite._req = old


@cases("offsite_b2_caps", SUBSETS)
def _caps(*have):
    r = b2run(_Fake(auth_v4(caps=("listBuckets",) + have)))
    missing = [c for c in offsite.NEED_CAPS if c not in have]
    if missing:
        assert not r["ok"] and all(m in r["error"] for m in missing), r
    else:
        assert r["ok"], r
    assert KEY not in json.dumps(r) and KID not in json.dumps(r)


@cases("offsite_b2_auth_rejected", [400, 401, 403, 404, 500, 503])
def _rejected(code):
    r = b2run(_Fake(auth_v4(), auth_code=code))
    assert not r["ok"] and f"HTTP {code}" in r["error"]


@cases("offsite_b2_bucket_type", [("allPrivate", True), ("allPublic", False), ("snapshot", False),
                                  ("restricted", False), ("", False), (None, False)])
def _btype(bt, ok):
    r = b2run(_Fake(auth_v4(), bucket_type=bt))
    assert r["ok"] is ok, r
    if not ok:
        assert "nicht privat" in r["error"]


@cases("offsite_b2_lifecycle", [
    ([{"daysFromHidingToDeleting": 1, "fileNamePrefix": ""}], True),
    ([{"daysFromHidingToDeleting": 7, "fileNamePrefix": None}], True),
    ([{"daysFromHidingToDeleting": 1}], True),
    ([{"daysFromHidingToDeleting": 1, "fileNamePrefix": "data/"}], False),
    ([{"daysFromHidingToDeleting": None, "fileNamePrefix": ""}], False),
    ([{"daysFromHidingToDeleting": 0, "fileNamePrefix": ""}], False),
    ([{"daysFromUploadingToHiding": 30, "fileNamePrefix": ""}], False),
    ([], False), (None, False),
    ([{"daysFromHidingToDeleting": 1, "fileNamePrefix": "x/"}, {"daysFromHidingToDeleting": 1, "fileNamePrefix": ""}], True),
])
def _lifecycle(rules, has):
    r = b2run(_Fake(auth_v4(), rules=rules))
    assert r["ok"] and r["lifecycle"] is has, r
    assert any("Keep only the last version" in w for w in r["warnings"]) is (not has)


@cases("offsite_b2_region", [
    ("https://s3.eu-central-003.backblazeb2.com", "eu-central-003", False),
    ("https://s3.eu-central-001.backblazeb2.com", "eu-central-001", False),
    ("https://s3.us-west-004.backblazeb2.com", "us-west-004", True),
    ("https://s3.us-west-002.backblazeb2.com", "us-west-002", True),
    ("https://s3.us-east-005.backblazeb2.com", "us-east-005", True),
    ("https://s3.ca-east-006.backblazeb2.com", "ca-east-006", True),
    ("https://s3.ap-southeast-002.backblazeb2.com", "ap-southeast-002", True),
])
def _region(ep, region, warn):
    r = b2run(_Fake(auth_v4(s3=ep)))
    assert r["ok"] and r["region"] == region and r["endpoint"] == ep
    assert any("nicht in der EU" in w for w in r["warnings"]) is warn


@cases("offsite_b2_bucket_scope", [
    (None, "ALLE Buckets"), ((), "ALLE Buckets"), ((("a", "x"), ("b", "y")), "2 Buckets"),
    ((("a", "x"), ("b", "y"), ("c", "z")), "3 Buckets"), ((("a", None),), "1 Buckets"), ((("a", ""),), "1 Buckets"),
])
def _scope(buckets, err):
    r = b2run(_Fake(auth_v4(buckets=buckets)))
    assert not r["ok"] and err in r["error"], r


@cases("offsite_b2_list_buckets_fails", [401, 403, 500])
def _listfail(code):
    r = b2run(_Fake(auth_v4(), list_code=code))
    assert r["ok"] and r["private"] is None and any("nicht prüfbar" in w for w in r["warnings"])


@cases("offsite_b2_api_version", [(True, "v4"), (False, "v3")])
def _ver(v4, ver):
    f = _Fake(auth_v4() if v4 else auth_v3(), v4=v4)
    assert b2run(f)["ok"]
    assert f"/b2api/{ver}/b2_list_buckets" in f.calls[-1][0]


@cases("offsite_parse_auth", [
    (auth_v4(), [{"id": "b1", "name": "example-backup"}]),
    (auth_v3(), [{"id": "b1", "name": "example-backup"}]),
    (auth_v4(buckets=None), None),
    ({"apiInfo": {"storageApi": {"allowed": {"bucketId": "z", "bucketName": "n", "capabilities": []}}}},
     [{"id": "z", "name": "n"}]),
    ({}, None),
    ({"apiInfo": None}, None),
])
def _parse_auth(j, want):
    assert offsite.parse_auth(j)[0] == want


SUMMARY = ('{"message_type":"summary","files_new":%d,"files_changed":%d,"data_added":%d,'
           '"total_files_processed":%d,"total_bytes_processed":%d,"snapshot_id":"%s"}')


@cases("offsite_summary", [(n, c, a, t) for n in (0, 1, 50) for c in (0, 3) for a in (0, 2048, 5 * 1024 ** 2)
                           for t in (0, 10)])
def _summary(new, changed, added, total):
    f = Path(tempfile.mkdtemp()) / "out.json"
    f.write_text('{"message_type":"status"}\n' + SUMMARY % (new, changed, added, total, 4096, "0123456789abcdef") + "\n")
    s = offsite.summary(f)
    assert s == dict(id="01234567", added=offsite.human(added), files=new + changed, total=total, bytes="4,0 KB")


@cases("offsite_summary_none", ["", "Fatal: x\n", '{"message_type":"status"}\n', "{kaputt\n", "[]\n",
                                '{"message_type":"verbose_status"}\n'])
def _summary_none(text):
    f = Path(tempfile.mkdtemp()) / "out.json"
    f.write_text(text)
    assert offsite.summary(f) is None


def test_offsite_summary_takes_last():
    f = Path(tempfile.mkdtemp()) / "out.json"
    f.write_text(SUMMARY % (1, 0, 0, 1, 0, "aaaaaaaaaaaa") + "\n" + SUMMARY % (2, 0, 0, 2, 0, "bbbbbbbbbbbb") + "\n")
    assert offsite.summary(f)["id"] == "bbbbbbbb"


@cases("offsite_latest_picks_newest", [list(p) for p in itertools.permutations(range(4))])
def _latest(order):
    snaps = [dict(id=f"{i}" * 64, short_id=f"{i}" * 8, time=f"2026-12-0{i + 1}T04:15:00+01:00", paths=[f"/p{i}"])
             for i in order]
    assert offsite.latest(snaps)["id"] == "33333333"


@cases("offsite_status_age", [(d, ok) for d in (0, 1, 3, 7, 8, 9, 30) for ok in (True, False, None)])
def _status(days, ok):
    d = Path(tempfile.mkdtemp())
    old = offsite.DATA, offsite.STATE
    offsite.DATA, offsite.STATE = d, d / "offsite.json"
    try:
        offsite.record(ok, "Snapshot x")
        j = json.loads(offsite.STATE.read_text())
        j["epoch"] = time.time() - days * 86400 - 60
        offsite.STATE.write_text(json.dumps(j))
        s = offsite.status()
        if ok is None:
            assert "inaktiv" in s
        elif ok and days >= 8:
            assert f"FEHLER: letzter Lauf vor {days} Tagen" in s
        elif ok:
            assert "OK – Snapshot x" in s
        else:
            assert "FEHLER – Snapshot x" in s
    finally:
        offsite.DATA, offsite.STATE = old


@cases("offsite_cli_usage", [[], ["gibtsnicht"], ["hilfe"]])
def _usage(args):
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()) as out:
        assert offsite.main(args) == 2
    assert "offsite.py summary" in out.getvalue()
