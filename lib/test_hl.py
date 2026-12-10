# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
import os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, os.path.dirname(__file__))
import hl


class T(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp()); hl.CONF = self.d
        (self.d / "telegram.env").write_text("TELEGRAM_CHAT_ID=111\n")
        os.environ.pop("TELEGRAM_CHAT_ID", None)

    def test_fallback_private(self):
        self.assertEqual(hl.topic("alpha"), ("111", None))
        self.assertEqual(hl.target_kw("alpha"), {"chat_id": "111"})

    def test_save_and_topic(self):
        hl.save_topic("alpha", -100, 7)
        self.assertEqual(hl.topic("alpha"), ("-100", 7))
        self.assertEqual(hl.target_kw("ALPHA"), {"chat_id": "-100", "message_thread_id": 7})
        self.assertEqual(hl.topic("beta"), ("111", None))
        self.assertEqual(oct((self.d / "telegram-group.env").stat().st_mode & 0o777), "0o600")

    def test_security_fallback(self):
        self.assertEqual(hl.topic("security"), ("111", None))
        hl.save_topic("system", -100, 2)
        self.assertEqual(hl.topic("security"), ("-100", 2))
        hl.save_topic("security", -100, 9)
        self.assertEqual(hl.topic("security"), ("-100", 9))
        self.assertEqual(hl.topic_from_title("🛡 Security"), "security")

    def test_title(self):
        for t, n in [("🛡 Security", "security"), ("System", "system"), ("⚙️ system", "system"), ("Random", None)]:
            self.assertEqual(hl.topic_from_title(t), n)

    def test_allowed_and_command(self):
        hl.save_topic("system", -100, 5)
        priv = {"from": {"id": 111}, "chat": {"id": 111}, "text": "/status"}
        self.assertTrue(hl.allowed(priv)); self.assertEqual(hl.command(priv, "AdminBot", "system"), "/status")
        other = {"from": {"id": 999}, "chat": {"id": -100}, "text": "/status"}
        self.assertFalse(hl.allowed(other))
        g = {"from": {"id": 111}, "chat": {"id": -100}, "text": "/status", "message_thread_id": 5, "is_topic_message": True}
        self.assertEqual(hl.command(g, "AdminBot", "system"), "/status")
        self.assertIsNone(hl.command(g, "AdminBot", "beta"))
        g2 = dict(g, text="/status@adminbot x", message_thread_id=9)
        self.assertEqual(hl.command(g2, "AdminBot", "system"), "/status")
        g3 = dict(g, text="/status@OtherBot")
        self.assertIsNone(hl.command(g3, "AdminBot", "system"))
        self.assertEqual(hl.reply_kw(g), {"chat_id": -100, "message_thread_id": 5})

    def test_other_group_resets_topics(self):
        hl.save_topic("alpha", -100, 7); hl.save_topic("beta", -100, 8)
        hl.save_topic("system", -200, 3)
        self.assertEqual(hl.topic("system"), ("-200", 3))
        self.assertEqual(hl.topic("alpha"), ("111", None))

    def test_allowed_cb_and_in_home(self):
        hl.save_topic("beta", -100, 8)
        q = {"from": {"id": 111}, "message": {"chat": {"id": -100}}}
        self.assertTrue(hl.allowed_cb(q))
        self.assertFalse(hl.allowed_cb({"from": {"id": 9}, "message": {"chat": {"id": -100}}}))
        self.assertFalse(hl.allowed_cb({"from": {"id": 111}, "message": {"chat": {"id": -555}}}))
        self.assertTrue(hl.in_home({"chat": {"id": 111}}, "beta"))
        self.assertTrue(hl.in_home({"chat": {"id": -100}, "message_thread_id": 8}, "beta"))
        self.assertFalse(hl.in_home({"chat": {"id": -100}, "message_thread_id": 9}, "beta"))
        self.assertFalse(hl.in_home({"chat": {"id": -100}, "message_thread_id": 8}, "alpha"))

    def test_set_commands_both_scopes(self):
        calls = []
        r = hl.set_commands("t", [("status", "S")], call=lambda m, **p: calls.append((m, p)) or {"ok": True})
        self.assertEqual(r, {"default": True, "all_group_chats": True})
        self.assertNotIn("scope", calls[0][1])
        self.assertEqual(calls[1][1]["scope"], {"type": "all_group_chats"})
        self.assertEqual(calls[1][1]["commands"], [{"command": "status", "description": "S"}])

    def test_telegram_topic_kwargs(self):
        hl.save_topic("system", -100, 5)
        (self.d / "bot-admin.env").write_text("TOKEN=x\n")
        sent = []
        orig = hl.urllib.request.urlopen
        hl.urllib.request.urlopen = lambda url, data=None, timeout=0: sent.append(hl.urllib.parse.parse_qs(data.decode()))
        try:
            self.assertTrue(hl.telegram("hi", "admin", "system"))
        finally:
            hl.urllib.request.urlopen = orig
        self.assertEqual(sent[0]["chat_id"], ["-100"]); self.assertEqual(sent[0]["message_thread_id"], ["5"])


if __name__ == "__main__":
    unittest.main()


class TestTelegramIPv4(unittest.TestCase):
    def test_telegram_only_ipv4(self):
        import socket
        fake = [(socket.AF_INET6, 1, 6, "", ("2001::1", 443, 0, 0)), (socket.AF_INET, 1, 6, "", ("1.2.3.4", 443))]
        orig = hl._orig_getaddrinfo
        hl._orig_getaddrinfo = lambda *a, **k: fake
        try:
            self.assertEqual([r[0] for r in socket.getaddrinfo("api.telegram.org", 443)], [socket.AF_INET])
            self.assertEqual(len(socket.getaddrinfo("example.com", 443)), 2)
        finally:
            hl._orig_getaddrinfo = orig
