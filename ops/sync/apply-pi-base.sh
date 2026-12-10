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
cd ~/pi-base && docker compose up -d
chmod +x ~/homelab/ops/tools/*.sh
bash ~/homelab/ops/admin/install.sh
bash ~/homelab/ops/backup/install.sh
bash ~/homelab/lab/install.sh
bash ~/homelab/security/report/install.sh || echo "secreport FEHLER"
bash ~/homelab/security/radar/install.sh || echo "security FEHLER"
bash ~/homelab/security/sentinel/install.sh || echo "sentinel FEHLER"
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
