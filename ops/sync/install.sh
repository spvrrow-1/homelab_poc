#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Einmalig pro Pi: cron-Eintrag für homelab-sync (alle 5 Min). Braucht ~/.ssh/homelab_deploy (Deploy-Key im Repo).
set -euo pipefail
command -v git >/dev/null && command -v rsync >/dev/null && command -v flock >/dev/null || { echo "git/rsync/flock fehlen"; exit 1; }
LINE="*/5 * * * * bash \$HOME/homelab/ops/sync/homelab-sync.sh >/dev/null 2>&1"
( crontab -l 2>/dev/null | grep -v homelab-sync.sh || true; echo "$LINE" ) | crontab -
echo installiert; crontab -l | grep homelab
