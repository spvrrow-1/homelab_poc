#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# pi-base: cron für das nächtliche Backup (03:30). Von ops/sync/apply-pi-base.sh aufgerufen, kein sudo.
set -euo pipefail
mkdir -p ~/backup-data
chmod +x ~/homelab/ops/backup/run.sh
D="\$HOME/homelab/ops/backup"
( crontab -l 2>/dev/null | grep -v ops/backup/run.sh || true
  echo "30 3 * * * flock -n \$HOME/backup-data/run.lock bash $D/run.sh >> \$HOME/backup-data/backup.log 2>&1"
) | crontab -
[ -w /srv/backup ] || echo "backup: /srv/backup gehört noch root -> einmal: sudo bash ~/homelab/ops/tools/backup-perms.sh"
echo "backup ok"
