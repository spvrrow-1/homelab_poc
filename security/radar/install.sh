#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Security-Bot (Thema Security) + CVE-/Patch-Radar. Von ops/sync/apply-pi-base.sh aufgerufen, kein sudo.
# Bot: cron jede Minute (flock), läuft nur mit ~/.config/homelab/bot-security.env.
# Radar: 07:23 und 19:23 (sendet über den Security-Bot, ohne dessen Token über den Admin-Bot).
set -euo pipefail
mkdir -p ~/security-data && chmod 700 ~/security-data
D="\$HOME/homelab/security/radar"
( crontab -l 2>/dev/null | grep -v "homelab/security/radar/" || true
  echo "* * * * * [ -f \$HOME/.config/homelab/bot-security.env ] && flock -n \$HOME/security-data/bot.lock python3 $D/bot.py >> \$HOME/security-data/bot.log 2>&1"
  echo "23 7,19 * * * nice -n 10 python3 $D/radar.py run >> \$HOME/security-data/radar.log 2>&1"
) | crontab -
bash ~/homelab/ops/tools/restart-if-changed.sh security "python3 .*homelab/security/radar/bot.py" ~/homelab/security/radar/bot.py \
  ~/homelab/security/radar/radar.py ~/homelab/lab/labctl.py
for f in ~/security-data/bot.log ~/security-data/radar.log; do
  [ -f "$f" ] && [ "$(stat -c %s "$f")" -gt 1000000 ] && tail -c 200000 "$f" > "$f.tmp" && mv "$f.tmp" "$f"
done
[ -f ~/.config/homelab/bot-security.env ] || echo "security: Token fehlt -> bash ~/homelab/ops/tools/setsecret.sh bot security"
echo "security ok"
