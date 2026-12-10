# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent)); sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "lib"))
import adminbot as ab

def test_poweroff_needs_confirmation(monkeypatch):
    calls = []
    monkeypatch.setattr(ab, "run", lambda *a: calls.append(a) or (0, "ok"))
    text, kb = ab.handle_callback("a|poweroff|pi-base|")
    assert "Strom" in text and calls == []
    datas = [b["callback_data"] for row in kb["inline_keyboard"] for b in row]
    assert "c|poweroff|pi-base|" in datas

def test_reboot_needs_confirmation(monkeypatch):
    calls = []
    monkeypatch.setattr(ab, "run", lambda *a: calls.append(a) or (0, "ok"))
    text, kb = ab.handle_callback("a|reboot|pi-services|")
    assert calls == [] and "pi-services" in text

def test_confirm_runs(monkeypatch):
    calls = []
    monkeypatch.setattr(ab, "run", lambda *a: calls.append(a) or (0, "ok"))
    ab.handle_callback("c|poweroff|pi-base|")
    assert calls == [("pi-base", "poweroff")]

def test_restart_service_runs(monkeypatch):
    calls = []
    monkeypatch.setattr(ab, "run", lambda *a: calls.append(a) or (0, "ok"))
    ab.handle_callback("c|restart|pi-services|uptime-kuma")
    assert calls == [("pi-services", "restart", "uptime-kuma")]

def test_unknown_host(monkeypatch):
    monkeypatch.setattr(ab, "run", lambda *a: (0, "ok"))
    text, kb = ab.handle_callback("a|reboot|evil|")
    assert "unbekannt" in text

def test_run_unreachable(monkeypatch):
    import subprocess
    def boom(*a, **k): raise subprocess.TimeoutExpired("ssh", 15)
    monkeypatch.setattr(ab.subprocess, "run", boom)
    rc, out = ab.run("pi-services", "status")
    assert rc == 255 and "nicht erreichbar" in out

def test_services_parsed():
    out = "host: pi-base\ndocker: uptime-kuma Up 5 hours · adguard Up 1 hour\nbot: secbot läuft\n"
    assert ab.services(out) == ["uptime-kuma", "adguard", "secbot"]


# ---------- Themen ----------
import os, tempfile
import hl

def _conf(monkeypatch):
    d = Path(tempfile.mkdtemp())
    (d / "telegram.env").write_text("TELEGRAM_CHAT_ID=111\n")
    os.environ.pop("TELEGRAM_CHAT_ID", None)
    monkeypatch.setattr(hl, "CONF", d)
    return d

def _gmsg(text, tid=5, title="🖥 System", frm=111, chat=-100):
    m = {"from": {"id": frm}, "chat": {"id": chat, "type": "supergroup"}, "text": text,
         "message_thread_id": tid, "is_topic_message": True}
    if title:
        m["reply_to_message"] = {"message_id": tid, "forum_topic_created": {"name": title}}
    return m

def test_hier_from_title_in_new_group(monkeypatch):
    _conf(monkeypatch)
    text, kb = ab.on_message(_gmsg("/hier@AdminBot"), "adminbot")
    assert "System" in text and "5" in text
    assert hl.topic("system") == ("-100", 5)

def test_hier_with_argument_and_reply(monkeypatch):
    _conf(monkeypatch)
    m = _gmsg("/hier security", tid=9, title=None)
    m["reply_to_message"] = {"message_id": 77, "text": "irgendwas"}
    text, _ = ab.on_message(m, "adminbot")
    assert "Security" in text and hl.topic("security") == ("-100", 9)

def test_hier_unknown_title_and_general(monkeypatch):
    _conf(monkeypatch)
    text, _ = ab.on_message(_gmsg("/hier", title="Random"), "adminbot")
    assert "kenne ich nicht" in text and hl.group_id() is None
    m = _gmsg("/hier"); m.pop("message_thread_id"); m["is_topic_message"] = False
    assert "Allgemein" in ab.on_message(m, "adminbot")[0]

def test_hier_only_owner_and_not_other_bot(monkeypatch):
    _conf(monkeypatch)
    assert ab.on_message(_gmsg("/hier", frm=999), "adminbot") is None
    assert ab.on_message(_gmsg("/hier@OtherBot"), "adminbot") is None
    assert hl.group_id() is None

def test_themen_and_commands_in_group(monkeypatch):
    _conf(monkeypatch)
    ab.on_message(_gmsg("/hier"), "adminbot")
    t, _ = ab.on_message(_gmsg("/themen", title=None), "adminbot")
    assert "System: Thread-ID 5" in t and "Message Thread ID“: 5" in t and "❌ Security" in t
    monkeypatch.setattr(ab, "run", lambda *a: (0, "ok"))
    assert ab.on_message(_gmsg("/status", title=None), "adminbot")[0].startswith("🖥")
    # /status ohne @ in fremdem Thema -> nicht für Admin
    assert ab.on_message(_gmsg("/status", tid=42, title=None), "adminbot") is None
    assert ab.on_message(_gmsg("/status@adminbot", tid=42, title=None), "adminbot") is not None
    # Fremde in der Gruppe
    assert ab.on_message(_gmsg("/status", frm=999, title=None), "adminbot") is None

def test_private_chat_still_works(monkeypatch):
    _conf(monkeypatch)
    priv = {"from": {"id": 111}, "chat": {"id": 111, "type": "private"}, "text": "/themen"}
    assert "Gruppe: noch nicht gesetzt" in ab.on_message(priv, "adminbot")[0]
    assert "nur in einem Thema" in ab.on_message(dict(priv, text="/hier"), "adminbot")[0]
    assert ab.on_message(dict(priv, text="hallo"), "adminbot") is None


# ---------- /actions ----------
def _datas(kb):
    return [b["callback_data"] for row in kb["inline_keyboard"] for b in row]

def test_actions_menu_per_device():
    text, kb = ab.actions_menu()
    assert "🖥 pi-base" in text and "🏠 pi-services" in text
    d = _datas(kb)
    for h in ("pi-base", "pi-services"):
        assert f"a|reboot|{h}|" in d and f"a|poweroff|{h}|" in d and f"s|{h}" in d
    assert all(len(x.encode()) <= 64 for x in d)

def test_actions_command_and_old_aliases(monkeypatch):
    _conf(monkeypatch)
    priv = {"from": {"id": 111}, "chat": {"id": 111, "type": "private"}}
    for t in ("/actions", "/a", "/pis", "/dienste", "/p"):
        assert ab.on_message(dict(priv, text=t), "adminbot")[0].startswith("⚙️ Aktionen"), t
    assert ab.on_message(dict(priv, text="/live"), "adminbot") == "live"
    assert ab.on_message(dict(priv, text="/l"), "adminbot") == "live"
    assert ab.handle_callback("m|pis")[0].startswith("⚙️") and ab.handle_callback("m|dienste")[0].startswith("⚙️")

def test_actions_shortcuts_unique_and_standard():
    names = {n: k for n, k, _ in ab.CMDS.tuples()}
    for n, k in (("status", "s"), ("delete", "d"), ("hilfe", "h"), ("actions", "a"), ("live", "l")):
        assert names[n] == k
    assert "/actions (/a)" in ab.HELP and "/live (/l)" in ab.HELP

def test_poweroff_flow_confirm_then_run(monkeypatch):
    calls = []
    monkeypatch.setattr(ab, "run", lambda *a: calls.append(a) or (0, "ok"))
    text, kb = ab.handle_callback("a|poweroff|pi-services|")
    assert "Strom aus/an" in text and calls == []
    assert "c|poweroff|pi-services|" in _datas(kb) and "m|actions" in _datas(kb)
    ab.handle_callback("c|poweroff|pi-services|")
    assert calls == [("pi-services", "poweroff")]

def test_service_restart_needs_confirmation(monkeypatch):
    calls = []
    status = "host: pi-base\ndocker: adguard Up 1 hour · uptime-kuma Up 2 hours\nbot: secbot läuft\n"
    monkeypatch.setattr(ab, "run", lambda *a: calls.append(a) or (0, status))
    text, kb = ab.handle_callback("s|pi-base")
    assert "v|pi-base|adguard" in _datas(kb) and "v|pi-base|secbot" in _datas(kb)
    calls.clear()
    text, kb = ab.handle_callback("v|pi-base|adguard")
    assert "a|restart|pi-base|adguard" in _datas(kb) and calls == []
    text, kb = ab.handle_callback("a|restart|pi-base|adguard")
    assert "adguard" in text and "neu starten?" in text and calls == []
    assert "c|restart|pi-base|adguard" in _datas(kb)
    ab.handle_callback("c|restart|pi-base|adguard")
    assert calls == [("pi-base", "restart", "adguard")]

def test_cancel_goes_back_without_running(monkeypatch):
    calls = []
    monkeypatch.setattr(ab, "run", lambda *a: calls.append(a) or (0, "ok"))
    text, _ = ab.handle_callback("m|actions")
    assert text.startswith("⚙️") and calls == []
    assert "Dienst fehlt" in ab.handle_callback("a|restart|pi-base|")[0]


# ---------- /live ----------
import io, json as _json, urllib.error

M_PI = {"host": "pi-base", "temp": 64.2, "throttled": "0x0", "load": [1.27, 0.5, 0.3], "ncpu": 4,
        "cpu": [1000, 10000], "ram": [1108, 3794], "disk": [11e9, 916e9, 2], "uptime": 49620,
        "containers": [{"n": "adguard", "s": "healthy"}, {"n": "uptime-kuma", "s": "unhealthy"},
                       {"n": "old", "s": "exited"}], "bots": ["secbot", "adminbot"]}

def test_host_block_format_and_trend():
    prev = dict(M_PI, temp=63.0, cpu=[900, 9000])
    t = ab.host_block("pi-base", M_PI, prev)
    assert "🖥 pi-base 64.2 °C ↑" in t and "✅ nicht gedrosselt" in t
    assert "CPU 10 %" in t and "Last 1.27" in t and "RAM 1.1/3.7 GB" in t
    assert "SSD 2 % (11/916 GB)" in t and "up 13 h 47 min" in t
    assert "adguard, uptime-kuma⚠" in t and "⛔ old" in t and "🤖 secbot, adminbot" in t
    assert "↓" in ab.host_block("pi-base", dict(M_PI, temp=60.0), prev)
    assert "→" in ab.host_block("pi-base", dict(M_PI, temp=63.2), prev)
    first = ab.host_block("pi-base", M_PI, None)
    assert "CPU" not in first and "↑" not in first
    assert "nicht erreichbar" in ab.host_block("pi-services", {"error": "x"}, None)

def test_throttled_decode():
    assert ab.throttled_text("0x50005") == "⚠️ 0x50005: Unterspannung, gedrosselt jetzt; Unterspannung, gedrosselt seit Boot"
    assert ab.throttled_text(None) == "throttled ?"

def test_render():
    data = {"pi-base": M_PI, "pi-services": dict(M_PI, host="pi-services", containers=[{"n": "app", "s": "up"}], bots=[])}
    t = ab.render(data, {}, 540, 10, "12:00:00")
    assert t.startswith("📈 Live · 12:00:00 · noch 9 Min · alle 10 s")
    assert "🏠 pi-services" in t and "🐳 app" in t
    assert len(t) < 4000

def _http_err(code, desc, retry=None):
    body = {"ok": False, "error_code": code, "description": desc}
    if retry:
        body["parameters"] = {"retry_after": retry}
    return urllib.error.HTTPError("u", code, desc, {}, io.BytesIO(_json.dumps(body).encode()))

class FakeTG:
    def __init__(self, fail=None):
        self.edits, self.fail = [], list(fail or [])
    def __call__(self, method, **p):
        if method == "editMessageText":
            if self.fail:
                e = self.fail.pop(0)
                if e:
                    raise e
            self.edits.append(p)
        return {"ok": True}

class Clock:
    def __init__(self): self.t, self.waits = 0.0, []
    def now(self): return self.t
    def wait(self, s): self.waits.append(s); self.t += s; return False

def _run(tg, clock, **kw):
    cols = []
    def collect():
        cols.append(clock.t)
        return {"pi-base": dict(M_PI, temp=60 + len(cols)), "pi-services": {"error": "weg"}}
    r = ab.LiveRun(tg, 1, 99, "x1", collect=collect, now=clock.now, wait=clock.wait, sleep=lambda s: clock.waits.append(("sleep", s)),
                   stamp=lambda: "t", **kw)
    return r, cols

def test_live_ticks_every_10s_and_ends_after_10min():
    tg, clock = FakeTG(), Clock()
    r, cols = _run(tg, clock)
    r.loop()
    assert len(cols) == 60 and cols[:3] == [0, 10, 20] and set(clock.waits) == {10}
    last = tg.edits[-1]
    assert "beendet (10 Min)" in last["text"] and "/live" in last["text"] and last["reply_markup"] == {"inline_keyboard": []}
    assert "↑" in tg.edits[1]["text"] and "🏠 pi-services ⚠️ nicht erreichbar" in tg.edits[0]["text"]
    assert _datas(tg.edits[0]["reply_markup"]) == ["l|stop|x1", "l|slow|x1"]

def test_live_slow_and_stop():
    tg, clock = FakeTG(), Clock()
    r, cols = _run(tg, clock)
    orig = clock.wait
    def wait(s):
        orig(s)
        if len(clock.waits) == 2: r.set_interval(ab.SLOW)
        if len(clock.waits) == 5: r.stop()
        return False
    r._wait = wait
    r.loop()
    assert clock.waits == [10, 10, 60, 60, 60]
    assert "l|fast|x1" in _datas(tg.edits[2]["reply_markup"]) and "alle 60 s" in tg.edits[2]["text"]
    assert "⏹ gestoppt" in tg.edits[-1]["text"] and len(cols) == 5

def test_live_not_modified_429_and_gone():
    clock = Clock()
    tg = FakeTG([_http_err(400, "Bad Request: message is not modified: specified new message content"),
                 _http_err(429, "Too Many Requests: retry after 7", 7), None,
                 _http_err(400, "Bad Request: message to edit not found")])
    r, cols = _run(tg, clock)
    r.loop()
    assert ("sleep", 7) in clock.waits
    assert r.reason == "gone" and len(cols) == 4 and len(tg.edits) == 1   # nach "gone" kein Abschluss-Edit

def test_live_stops_after_repeated_errors():
    clock = Clock()
    tg = FakeTG([_http_err(400, "Bad Request: something odd")] * 3)
    r, cols = _run(tg, clock)
    r.loop()
    assert "abgebrochen" in r.reason and len(cols) == 3 and "abgebrochen" in tg.edits[-1]["text"]

def test_only_one_live_run(monkeypatch):
    started, made = [], []
    class R:
        def __init__(self, call, chat, mid, rid): self.id, self.mid, self.reason = rid, mid, ""; made.append(self)
        def start(self): started.append(self.id)
        def stop(self, reason="⏹ gestoppt"): self.reason = reason
        def set_interval(self, s): self.interval = s
    monkeypatch.setattr(ab, "LIVE", {"run": None, "n": 0})
    mids = iter([10, 11])
    sender = lambda text, kb, to: next(mids)
    a = ab.start_live({"chat_id": 1}, sender=sender, factory=R)
    b = ab.start_live({"chat_id": 1}, sender=sender, factory=R)
    assert a.reason == "⏹ beendet (neuer Lauf)" and b.reason == "" and ab.LIVE["run"] is b and len(started) == 2
    assert ab.live_callback(f"l|stop|{a.id}") == ("abgelaufen", True)
    assert ab.live_callback(f"l|slow|{b.id}") == ("🐢 60 s", False) and b.interval == ab.SLOW
    assert ab.live_callback(f"l|stop|{b.id}") == ("⏹", False) and b.reason == "⏹ gestoppt"

def test_metrics_parses_last_json_line(monkeypatch):
    monkeypatch.setattr(ab, "run", lambda *a: (0, "Warnung irgendwas\n" + _json.dumps(M_PI)))
    assert ab.metrics("pi-base")["temp"] == 64.2
    monkeypatch.setattr(ab, "run", lambda *a: (255, "⚠️ pi-services nicht erreichbar"))
    assert "error" in ab.metrics("pi-services")

def test_hier_short_form(monkeypatch):
    _conf(monkeypatch)
    text, _ = ab.on_message(_gmsg("/hi"), "adminbot")
    assert "System" in text and hl.topic("system") == ("-100", 5)


# ---------- /sicherheit ----------
def test_sicherheit_command_and_short(monkeypatch):
    _conf(monkeypatch)
    priv = {"from": {"id": 111}, "chat": {"id": 111, "type": "private"}}
    assert ab.on_message(dict(priv, text="/sicherheit"), "adminbot") == "sec"
    assert ab.on_message(dict(priv, text="/si"), "adminbot") == "sec"
    assert "/sicherheit (/si)" in ab.HELP

def test_sicherheit_in_security_topic(monkeypatch):
    d = _conf(monkeypatch)
    (d / "telegram-group.env").write_text("GROUP_ID=-100\nTOPIC_SYSTEM=5\nTOPIC_SECURITY=12\n")
    assert ab.on_message(_gmsg("/sicherheit", tid=12, title=None), "adminbot") == "sec"
    assert ab.on_message(_gmsg("/sicherheit", tid=42, title=None), "adminbot") is None

def test_start_security_spawns_report(monkeypatch, tmp_path):
    monkeypatch.setattr(ab.Path, "home", lambda: tmp_path)
    seen = {}
    def popen(args, **kw):
        seen["args"], seen["kw"] = args, kw
    txt = ab.start_security({"chat_id": -100, "message_thread_id": 12}, popen=popen)
    assert txt.startswith("🛡")
    assert seen["args"][1].endswith("security/report/report.py") and seen["args"][2:] == ["send", "-100", "12"]
    assert seen["kw"]["start_new_session"] is True
    ab.start_security({"chat_id": 111}, popen=popen)
    assert seen["args"][2:] == ["send", "111", ""]

def test_themen_shows_security_fallback(monkeypatch):
    _conf(monkeypatch)
    ab.on_message(_gmsg("/hier"), "adminbot")
    t = ab.themen_text()
    assert "❌ Security: fehlt" in t and "Sicherheitsbericht" in t
    text, _ = ab.on_message(_gmsg("/hier security", tid=12, title=None), "adminbot")
    assert "Security gespeichert (ID 12)" in text
    assert "✅ Security: Thread-ID 12" in ab.themen_text()


# ---------- Security-Bot vorhanden: /lab, /sicherheit nur noch Verweis ----------
def _sec(monkeypatch):
    d = _conf(monkeypatch)
    (d / "bot-security.env").write_text("TOKEN=x\n")
    (d / "telegram-group.env").write_text("GROUP_ID=-100\nTOPIC_SYSTEM=5\nTOPIC_SECURITY=12\n")
    monkeypatch.setattr(ab.hl, "username", lambda tok, tries=5, wait=10: "secbot")
    ab._SEC_USER.clear()
    return d

def test_security_bot_alias_points_there(monkeypatch):
    _sec(monkeypatch)
    priv = {"from": {"id": 111}, "chat": {"id": 111, "type": "private"}}
    for cmd in ("/lab", "/lb", "/sicherheit", "/si"):
        text, kb = ab.on_message(dict(priv, text=cmd), "adminbot")
        assert "@secbot" in text and kb is None, cmd
    text, _ = ab.on_message(_gmsg("/lab@adminbot", tid=5, title=None), "adminbot")
    assert "/lab gibt es jetzt bei @secbot" in text

def test_security_topic_left_to_security_bot(monkeypatch):
    _sec(monkeypatch)
    assert ab.on_message(_gmsg("/sicherheit", tid=12, title=None), "adminbot") is None
    assert ab.on_message(_gmsg("/status", tid=12, title=None), "adminbot") is None


import unittest


class TestDeferredEdit(unittest.TestCase):
    def test_429_defers_without_blocking(self):
        import urllib.error, io, json as _j
        calls = []
        def fake_call(method, **p):
            calls.append((method, p.get("text")))
            if len([c for c in calls if c[0] == "editMessageText"]) == 1:
                body = io.BytesIO(_j.dumps({"error_code": 429, "description": "Too Many Requests", "parameters": {"retry_after": 30}}).encode())
                raise urllib.error.HTTPError("u", 429, "x", {}, body)
            return {"ok": True}
        orig = ab.call
        ab.call = fake_call
        ab.DEFERRED.clear()
        try:
            m = {"chat": {"id": -1}, "message_id": 9}
            t = ab.time.time()
            ab.show(m, "A", {"inline_keyboard": []})
            self.assertLess(ab.time.time() - t, 1)            # kein 30-s-Schlaf
            ab.show(m, "B", {"inline_keyboard": []})          # neuester Stand gewinnt
            self.assertEqual(ab.DEFERRED[(-1, 9)][0], "B")
            self.assertIsNotNone(ab.flush_deferred(now=t))     # noch nicht fällig
            self.assertIsNone(ab.flush_deferred(now=t + 31))   # nachgeholt
            self.assertEqual([c for c in calls if c[0] == "editMessageText"][-1][1], "B")
        finally:
            ab.call = orig
            ab.DEFERRED.clear()
