#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Totmannschalter healthchecks.io: cron alle 5 Min (beide Pis). Von ops/sync/apply-<host>.sh
# aufgerufen, kein sudo, idempotent. Ohne Ping-URL (setsecret.sh hc) tut hc.sh nichts.
set -euo pipefail
mkdir -p ~/.cache/homelab
chmod +x ~/homelab/ops/healthcheck/hc.sh
D="\$HOME/homelab/ops/healthcheck"; L="\$HOME/.cache/homelab"
( crontab -l 2>/dev/null | grep -v "ops/healthcheck/hc.sh" || true
  echo "*/5 * * * * flock -n $L/hc.lock timeout 120 bash $D/hc.sh >> $L/hc.log 2>&1"
) | crontab -
f=~/.cache/homelab/hc.log
if [ -f "$f" ] && [ "$(stat -c%s "$f")" -gt 200000 ]; then tail -c 50000 "$f" > "$f.tmp" && mv "$f.tmp" "$f"; fi
echo "healthcheck ok"
