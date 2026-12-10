#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# pi-base: cron für Offsite-Backup (So 04:15) und Restore-Test (vierteljährlich am 1. um 05:40).
# Von ops/sync/apply-pi-base.sh aufgerufen, kein sudo, idempotent. Ohne Secrets laufen die Skripte
# zwar an, tun aber nichts (siehe ops/backup/offsite.sh). Ändert keine anderen cron-Zeilen.
set -euo pipefail
mkdir -p ~/backup-data && chmod 700 ~/backup-data
chmod +x ~/homelab/ops/backup/offsite.sh ~/homelab/ops/backup/offsite-restore-test.sh
D="\$HOME/homelab/ops/backup"; L="\$HOME/backup-data"
( crontab -l 2>/dev/null | grep -v -e "ops/backup/offsite.sh" -e "ops/backup/offsite-restore-test.sh" || true
  echo "15 4 * * 0 bash $D/offsite.sh >> $L/offsite.log 2>&1"
  echo "40 5 1 1,4,7,10 * bash $D/offsite-restore-test.sh >> $L/offsite.log 2>&1"
) | crontab -
f=~/backup-data/offsite.log   # Log klein halten
if [ -f "$f" ] && [ "$(stat -c%s "$f")" -gt 1000000 ]; then tail -c 200000 "$f" > "$f.tmp" && mv "$f.tmp" "$f"; fi
command -v restic >/dev/null || echo "offsite: restic fehlt -> sudo apt install -y restic"
echo "offsite ok"
