#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# pi-base: Admin-Bot per cron (jede Minute, flock) – läuft nur, wenn sein Token lokal liegt.
set -euo pipefail
mkdir -p ~/admin-data
chmod +x ~/homelab/ops/admin/agent.sh
D="\$HOME/homelab/ops/admin"
( crontab -l 2>/dev/null | grep -v -e admin/adminbot.py || true
  echo "* * * * * [ -f \$HOME/.config/homelab/bot-admin.env ] && flock -n \$HOME/admin-data/bot.lock python3 $D/adminbot.py >> \$HOME/admin-data/bot.log 2>&1"
) | crontab -
bash ~/homelab/ops/tools/restart-if-changed.sh adminbot "python3 .*adminbot.py" ~/homelab/ops/admin/adminbot.py ~/homelab/lab/labctl.py
echo "admin ok"
