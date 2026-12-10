#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# pi-services: Staging für das Backup (03:15). pi-base holt ~/backup-staging um 03:30 nur lesend ab (rrsync -ro).
# Von ops/sync/apply-pi-services.sh aufgerufen, kein sudo.
set -euo pipefail
mkdir -p ~/backup-staging ~/.cache && chmod 700 ~/backup-staging
( crontab -l 2>/dev/null | grep -v "ops/backup/bk.py stage" || true
  echo "15 3 * * * flock -n \$HOME/.cache/backup-stage.lock python3 \$HOME/homelab/ops/backup/bk.py stage pi-services \$HOME/backup-staging >> \$HOME/.cache/backup-stage.log 2>&1"
) | crontab -
echo "backup-staging ok"
