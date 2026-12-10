# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Köder-Ports (pi-base): lauscht NUR auf der Tailscale-IP an Ports, die niemand Legitimes nutzt.
Jede Verbindung = Alarm (je Quelle max. 1× in 30 Min). Antwortet mit einem kurzen, unechten Banner und trennt.
Ports < 1024 (SMB 445, Telnet 23) bräuchten root -> bewusst weggelassen. 2222 gehört dem Lab.
Start: cron jede Minute mit flock (läuft dauerhaft; ohne Tailscale-IP beendet er sich und cron versucht es erneut)."""
import asyncio
import sys
import time

import core

BANNERS = {
    "ssh": b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n",
    "http": (b"HTTP/1.1 401 Unauthorized\r\nServer: lighttpd\r\nWWW-Authenticate: Basic realm=\"Router Admin\"\r\n"
             b"Content-Length: 0\r\nConnection: close\r\n\r\n"),
    "vnc": b"RFB 003.008\n",
    "rdp": b"",
}


def describe(port, kind, ip, peek, c):
    first = peek.split(b"\r\n")[0][:60].decode("ascii", "replace") if peek else ""
    first = "".join(ch for ch in first if ch.isprintable())
    return f"Köder-Port {port} ({kind}) berührt von {ip} ({core.ip_name(c, ip)})" + (f": „{first}“" if first else "")


class Pot:
    def __init__(self, c, cfg, send=None):
        self.c, self.cfg, self.send = c, cfg, send

    def hit(self, port, kind, ip, peek=b""):
        """Ein Kontakt -> Alarm (Entprellung je Quelle)."""
        return core.alert(self.c, "honeypot", f"honeypot:{ip}", describe(port, kind, ip, peek, self.c),
                          allow_key=f"honeypot:{ip}", cfg=self.cfg, send=self.send)

    async def handle(self, reader, writer, port, kind):
        ip = (writer.get_extra_info("peername") or ("?",))[0]
        peek = b""
        try:
            if kind == "http":
                peek = await asyncio.wait_for(reader.read(256), 3)
            if BANNERS.get(kind):
                writer.write(BANNERS[kind])
                await writer.drain()
            if kind != "http":
                peek = await asyncio.wait_for(reader.read(256), 3)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass
        try:
            self.hit(port, kind, ip, peek)      # bewusst im Event-Loop: SQLite-Verbindung gehört diesem Thread
        except Exception as e:
            print("hit", type(e).__name__, e, flush=True)


async def serve(pot, ip, ports):
    servers = []
    for p, kind in ports.items():
        try:
            servers.append(await asyncio.start_server(
                lambda r, w, p=int(p), k=kind: pot.handle(r, w, p, k), ip, int(p), reuse_address=True))
        except OSError as e:
            print(f"Port {p} nicht belegbar: {e.strerror}", flush=True)
    if not servers:
        return 1
    print(time.strftime("%F %T"), "Köder aktiv auf", ip, ", ".join(str(s.sockets[0].getsockname()[1]) for s in servers), flush=True)
    await asyncio.gather(*(s.serve_forever() for s in servers))
    return 0


def main():
    cfg = core.config()
    if not cfg["honeypot_ip"]:   # nie auf allen Schnittstellen lauschen
        print("PI_BASE_TS_IP fehlt (~/.config/homelab/homelab.env) – Köder aus", flush=True)
        return 1
    c = core.db()
    c.execute("pragma busy_timeout=10000")
    return asyncio.run(serve(Pot(c, cfg), cfg["honeypot_ip"], cfg["honeypot_ports"]))


if __name__ == "__main__":
    sys.exit(main())
