// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Luca Knaak
// TCP-Weiterleitung für Oberflächen, die nur über Tailscale erreichbar sein sollen (hier: Uptime Kuma).
// Läuft als eigener Container (tsproxy) im Compose-Projekt von pi-base; NUR dieser Container veröffentlicht den Port,
// und nur an der Tailscale-IP. Der eigentliche Dienst veröffentlicht nichts und startet deshalb auch dann, wenn
// Tailscale beim Booten später kommt. Den Proxy startet ops/tools/ipbind-ensure.sh (cron) nach.
//   TSPROXY="3001=uptime-kuma:3001"   -> lauscht im Container auf 3001, leitet an Dienst:Port
"use strict";
const net = require("net");

function parse(spec) {
  return String(spec || "").split(",").map((s) => s.trim()).filter(Boolean).map((s) => {
    const m = /^(\d+)=([A-Za-z0-9_.-]+):(\d+)$/.exec(s);
    if (!m) throw new Error(`TSPROXY-Eintrag ungültig: ${s}`);
    const r = { listen: Number(m[1]), host: m[2], port: Number(m[3]) };
    for (const p of [r.listen, r.port]) {
      if (p < 1 || p > 65535) throw new Error(`TSPROXY-Port ungültig: ${s}`);
    }
    return r;
  });
}

function serve({ listen, host, port }, bind = "0.0.0.0") {
  const srv = net.createServer((c) => {
    const u = net.connect(port, host);   // Name wird je Verbindung aufgelöst -> Neustart des Ziels egal
    const kill = () => { c.destroy(); u.destroy(); };
    c.on("error", kill);
    u.on("error", kill);
    c.pipe(u);
    u.pipe(c);
  });
  srv.listen(listen, bind);
  return srv;
}

if (require.main === module) {
  let rules;
  try {
    rules = parse(process.env.TSPROXY);
  } catch (e) {
    console.error(e.message);
    process.exit(2);
  }
  if (!rules.length) {
    console.error("TSPROXY fehlt");
    process.exit(2);
  }
  for (const r of rules) {
    serve(r).on("error", (e) => { console.error(`${r.listen}: ${e.message}`); process.exit(1); });
    console.log(`tsproxy ${r.listen} -> ${r.host}:${r.port}`);
  }
}

module.exports = { parse, serve };
