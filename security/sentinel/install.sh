#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Von ops/sync/apply-pi-base.sh und ops/sync/apply-pi-services.sh aufgerufen. Kein sudo nötig (Journal: Gruppe adm, steht auf beiden Pis).
# Wächter jede Minute (flock); auf pi-base zusätzlich die Köder-Ports (Dauerprozess, cron startet neu).
set -euo pipefail
mkdir -p ~/sentinel-data && chmod 700 ~/sentinel-data
D="\$HOME/homelab/security/sentinel"; L="\$HOME/sentinel-data"
( crontab -l 2>/dev/null | grep -v "homelab/security/sentinel/" || true
  echo "* * * * * flock -n $L/run.lock timeout 240 nice -n 5 python3 $D/sentinel.py run >> $L/cron.log 2>&1"
  [ "$(hostname)" = pi-base ] && echo "* * * * * flock -n $L/honeypot.lock python3 $D/honeypot.py >> $L/honeypot.log 2>&1"
  true
) | crontab -
for f in ~/sentinel-data/cron.log ~/sentinel-data/honeypot.log; do   # Logs klein halten
  if [ -f "$f" ] && [ "$(stat -c%s "$f")" -gt 1000000 ]; then tail -c 200000 "$f" > "$f.tmp" && mv "$f.tmp" "$f"; fi
done
if [ "$(hostname)" = pi-base ]; then
  bash ~/homelab/ops/tools/restart-if-changed.sh honeypot "python3 .*security/sentinel/honeypot.py" \
    ~/homelab/security/sentinel/honeypot.py ~/homelab/security/sentinel/core.py
  # Security-Bot lädt security/sentinel/core.py einmal (Knopf „✅ war ich“) -> bei Änderung neu starten (cron startet ihn)
  bash ~/homelab/ops/tools/restart-if-changed.sh security-sentinel "python3 .*homelab/security/radar/bot.py" ~/homelab/security/sentinel/core.py
fi
echo "sentinel ok"
