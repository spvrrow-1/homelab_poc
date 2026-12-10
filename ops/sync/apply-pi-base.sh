#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# pi-base: spielt den aktuellen Stand ein (von homelab-sync.sh nach jeder Änderung an main aufgerufen).
set -euo pipefail
mkdir -p ~/pi-base ~/.cache/homelab
rm -f ~/.cache/homelab/restarted
rsync -a --exclude kuma/ --exclude adguard/ ~/homelab/services/pi-base/ ~/pi-base/
chmod +x ~/pi-base/*.sh
LINE="*/5 * * * * bash \$HOME/pi-base/watchdog.sh >/dev/null 2>&1"
( crontab -l 2>/dev/null | grep -v pi-base/watchdog.sh || true; echo "$LINE" ) | crontab -
[ -f ~/.config/homelab/homelab.env ] && . ~/.config/homelab/homelab.env
[[ "${PI_BASE_TS_IP:-}" =~ ^100\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "PI_BASE_TS_IP fehlt/ungültig in ~/.config/homelab/homelab.env"; exit 1; }
( umask 077; echo "PI_BASE_TS_IP=$PI_BASE_TS_IP" > ~/pi-base/.env )   # für docker compose (Port von tsproxy)
cd ~/pi-base && docker compose up -d uptime-kuma adguard
# Kuma-Oberfläche nur über Tailscale (tsproxy an PI_BASE_TS_IP:3001). Fehlt die IP gerade, darf das den Apply nicht
# abbrechen: ipbind-ensure.sh (cron) startet den Proxy nach. Bewusst aus: ~/.homelab-state/ipbind/pi-base-tsproxy.aus
IPB="bash \$HOME/homelab/ops/tools/ipbind-ensure.sh $PI_BASE_TS_IP pi-base-tsproxy"
mkdir -p ~/.homelab-state
( crontab -l 2>/dev/null | grep -v ops/tools/ipbind-ensure.sh || true
  echo "* * * * * flock -n \$HOME/.homelab-state/ipbind.lock $IPB >> \$HOME/.homelab-state/ipbind.log 2>&1" ) | crontab -
if [ ! -f ~/.homelab-state/ipbind/pi-base-tsproxy.aus ]; then
  docker compose up -d tsproxy >/dev/null 2>&1 || echo "tsproxy wartet auf Tailscale-IP (ipbind-ensure startet ihn)"
fi
chmod +x ~/homelab/ops/tools/*.sh
bash ~/homelab/ops/admin/install.sh
bash ~/homelab/ops/backup/install.sh
bash ~/homelab/lab/install.sh
bash ~/homelab/security/report/install.sh || echo "secreport FEHLER"
bash ~/homelab/security/radar/install.sh || echo "security FEHLER"
bash ~/homelab/security/sentinel/install.sh || echo "sentinel FEHLER"
bash ~/homelab/ops/backup/offsite-install.sh || echo "offsite FEHLER"
bash ~/homelab/ops/healthcheck/install.sh || echo "healthcheck FEHLER"
# Update-Meldung: welche Bots wurden neu gestartet, wann laufen sie wieder (cron startet sie binnen 1 Min)
R=~/.cache/homelab/restarted
if [ -s "$R" ]; then
  names=$(cut -d'|' -f1 "$R" | paste -sd, - | sed 's/,/, /g')
  bash ~/homelab/ops/tools/notify.sh "🔄 pi-base: Update ($names, ~1 Min)"
  ok=1
  for i in $(seq 1 30); do
    ok=1; while IFS='|' read -r n pat; do pgrep -f "$pat" >/dev/null || ok=0; done < "$R"
    [ $ok -eq 1 ] && break; sleep 5
  done
  if [ $ok -eq 1 ]; then bash ~/homelab/ops/tools/notify.sh "✅ pi-base: Update fertig ($names)"
  else bash ~/homelab/ops/tools/notify.sh "⚠️ pi-base: $names nach Update nicht gestartet"; fi
fi
echo ok
