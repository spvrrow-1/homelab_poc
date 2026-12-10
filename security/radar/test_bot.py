# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
import os, sqlite3, sys, tempfile, time, unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent / "lib"))
import hl  # noqa: E402
import radar  # noqa: E402
import bot  # noqa: E402


def gmsg(text, tid=None, frm=111, chat=-100):
    m = {"message_id": 7, "from": {"id": frm}, "chat": {"id": chat, "type": "supergroup"}, "text": text}
    if tid:
        m.update(message_thread_id=tid, is_topic_message=True)
    return m


def pmsg(text, frm=111):
    return {"message_id": 8, "from": {"id": frm}, "chat": {"id": 111, "type": "private"}, "text": text}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        conf = self.tmp / "conf"
        conf.mkdir()
        (conf / "telegram.env").write_text("TELEGRAM_CHAT_ID=111\n")
        (conf / "telegram-group.env").write_text("GROUP_ID=-100\nTOPIC_SYSTEM=5\n")
        os.environ.pop("TELEGRAM_CHAT_ID", None)
        self.p = [mock.patch.object(hl, "CONF", conf), mock.patch.object(radar, "DATA", self.tmp),
                  mock.patch.object(radar, "MODE_FILE", self.tmp / "mode.json"),
                  mock.patch.object(radar, "INVENTORY", self.tmp / "inv.json"),
                  mock.patch.object(bot, "SENTINEL_DB", self.tmp / "sentinel.db"),
                  mock.patch.object(bot, "BOT_USER", "secbot"),
                  mock.patch.object(bot.tgcmd, "STATE", self.tmp / "state"),
                  mock.patch.object(bot, "_LOG", None)]
        for p in self.p:
            p.start()
        self.calls = []
        self.p2 = mock.patch.object(bot, "call", lambda m, **k: self.calls.append((m, k)) or
                                    {"ok": True, "result": {"message_id": 99, "chat": {"id": k.get("chat_id")}}})
        self.p2.start()
        self.conf = conf

    def tearDown(self):
        self.p2.stop()
        for p in reversed(self.p):
            p.stop()
        os.environ.pop("TELEGRAM_CHAT_ID", None)

    def set_topic(self):
        (self.conf / "telegram-group.env").write_text("GROUP_ID=-100\nTOPIC_SYSTEM=5\nTOPIC_SECURITY=12\n")


class TestCommands(Base):
    def test_cmds_standard(self):
        h = bot.HELP
        for s in ("/status (/s)", "/lab (/lb)", "/sicherheit (/si)", "/radar (/r)", "/alarme (/a)", "/mode (/m)",
                  "/delete (/d)", "/hilfe (/h)"):
            self.assertIn(s, h)
        self.assertEqual(bot.CMDS.resolve("/r"), "/radar")
        self.assertEqual(bot.CMDS.resolve("/"), "/hilfe")

    def test_private_status_and_help(self):
        with mock.patch.object(bot.labmod, "running", lambda: []):
            text, kb = bot.on_message(pmsg("/s"))
        self.assertIn("🛰 Radar an", text)
        self.assertIn("Sentinel: nicht eingerichtet", text)
        self.assertIn("🧪 Lab: aus", text)
        self.assertEqual(bot.on_message(pmsg("/"))[0], bot.HELP)
        self.assertEqual(bot.on_message(pmsg("/unbekannt"))[0], bot.HELP)

    def test_only_owner(self):
        self.assertIsNone(bot.on_message(pmsg("/status", frm=222)))
        self.assertIsNone(bot.on_message(gmsg("/status@secbot", tid=12, frm=222)))

    def test_group_without_own_topic_leaves_system_alone(self):
        # TOPIC_SECURITY fehlt -> Fallback wäre System; ohne @ darf der Bot dort nicht antworten
        self.assertIsNone(bot.on_message(gmsg("/status", tid=5)))
        self.assertIsNotNone(bot.on_message(gmsg("/radar@secbot", tid=5)))
        self.assertIsNone(bot.on_message(gmsg("/status@adminbot", tid=5)))

    def test_group_own_topic(self):
        self.set_topic()
        self.assertIn("Treffer", bot.on_message(gmsg("/radar", tid=12))[0])
        self.assertIsNone(bot.on_message(gmsg("/radar", tid=5)))

    def test_lab_and_sicherheit(self):
        with mock.patch.object(bot.labmod, "running", lambda: []):
            text, kb = bot.on_message(pmsg("/lb"))
        self.assertIn("Übungs-Lab", text)
        self.assertTrue(any(b["callback_data"].startswith("lab|") for r in kb["inline_keyboard"] for b in r))
        seen = {}
        with mock.patch.object(bot.Path, "home", lambda: self.tmp):
            txt = bot.start_security({"chat_id": -100, "message_thread_id": 12},
                                     popen=lambda a, **k: seen.update(args=a, kw=k))
        self.assertTrue(txt.startswith("🛡"))
        self.assertEqual(seen["args"][2:], ["send", "-100", "12"])
        self.assertTrue(seen["args"][1].endswith("security/report/report.py"))
        self.assertTrue(seen["kw"]["start_new_session"])

    def test_alarme(self):
        self.assertIn("nicht eingerichtet", bot.alarme_text())
        c = sqlite3.connect(self.tmp / "sentinel.db")
        c.execute("create table alerts(id integer primary key, ts int, host text, kind text, key text, sev text, text text)")
        self.assertEqual(bot.alarme_text(), "🚨 Keine Sentinel-Alarme.")
        now = int(time.time())
        c.executemany("insert into alerts(ts, host, sev, text) values(?,?,?,?)",
                      [(now - 100, "pi-base", "🚨", "SSH-Login von 1.2.3.4\nDetails"), (now - 9 * 86400, "pi-services", "⚠️", "alt")])
        c.commit()
        t = bot.alarme_text()
        self.assertIn("🚨 pi-base: SSH-Login von 1.2.3.4", t)
        self.assertNotIn("Details", t)
        self.assertLess(t.index("pi-base"), t.index("pi-services"))
        self.assertIn("1 Alarme 24 h · 1 in 7 T", bot.sentinel_line())

    def test_messages_remembered_for_delete(self):
        bot.on_message(pmsg("/radar"))
        bot.send({"chat_id": 111}, "x")
        log = bot.msglog()
        self.assertIn(8, log.ids(111, "me"))
        self.assertIn(99, log.ids(111, "bot"))


class TestCallbacks(Base):
    def q(self, data, frm=111, chat=111):
        return {"id": "cb1", "from": {"id": frm}, "data": data,
                "message": {"message_id": 50, "chat": {"id": chat}, "text": "🚨 pi-base: Login"}}

    def test_dispatch_by_prefix_and_owner(self):
        hits = []
        bot.register_callback("xy:", lambda q, ui: hits.append(q["data"]))
        try:
            self.assertTrue(bot.dispatch(self.q("xy:1")))
            self.assertFalse(bot.dispatch(self.q("zz|1")))
            self.assertFalse(bot.dispatch(self.q("xy:2", frm=222)))
            self.assertEqual(hits, ["xy:1"])
            self.assertEqual(sum(1 for m, _ in self.calls if m == "answerCallbackQuery"), 3)
        finally:
            bot.CALLBACKS[:] = [(p, f) for p, f in bot.CALLBACKS if p != "xy:"]

    def test_mode_buttons(self):
        bot.dispatch(self.q("mode|off"))
        self.assertFalse(radar.mode()["radar"])
        bot.dispatch(self.q("mode|mute"))
        self.assertTrue(radar.muted())
        text, kb = bot.mode_panel()
        self.assertIn("🔕 stumm bis", text)
        self.assertIn("Einbruchsalarme kommen immer", text)
        bot.dispatch(self.q("mode|loud"))
        bot.dispatch(self.q("mode|on"))
        self.assertFalse(radar.muted())
        self.assertTrue(radar.mode()["radar"])
        self.assertTrue(any(m == "editMessageText" for m, _ in self.calls))

    def test_lab_callback(self):
        with mock.patch.object(bot.labmod, "callback", lambda d, show: ("📊 Lab ist aus", None)) as _:
            bot.dispatch(self.q("lab|stand"))
        ed = [k for m, k in self.calls if m == "editMessageText"]
        self.assertEqual(ed[-1]["text"], "📊 Lab ist aus")

    def test_sentinel_hook(self):
        class Fake:
            @staticmethod
            def on_callback(q):
                return "✅ gemerkt: ip:1.2.3.4 24 h still" if q["data"] == "sn:ok:pi-base:3" else None
        with mock.patch.dict(bot._SENTINEL, {"mod": Fake}):
            bot.dispatch(self.q("sn:ok:pi-base:3"))
        ans = [k for m, k in self.calls if m == "answerCallbackQuery"]
        self.assertTrue(ans[-1]["text"].startswith("✅ gemerkt"))
        ed = [k for m, k in self.calls if m == "editMessageText"]
        self.assertIn("🚨 pi-base: Login\n✅ gemerkt", ed[-1]["text"])
        with mock.patch.dict(bot._SENTINEL, {"mod": None}):
            bot.dispatch(self.q("sn:ok:pi-base:4"))
        self.assertEqual([k for m, k in self.calls if m == "answerCallbackQuery"][-1]["text"], "Sentinel fehlt")

    def test_radar_inventory_button(self):
        bot.dispatch(self.q("rd|inv"))
        sent = [k for m, k in self.calls if m == "sendMessage"]
        self.assertIn("Noch kein Inventar", sent[-1]["text"])

    def test_delete_panel(self):
        text, kb = bot.on_message(pmsg("/d"))
        self.assertIn("Aufräumen", text)
        bot.dispatch(self.q("del|no"))
        self.assertTrue(any(m == "deleteMessages" for m, _ in self.calls))


if __name__ == "__main__":
    unittest.main()
