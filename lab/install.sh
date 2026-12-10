#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Übungs-Lab einrichten (läuft bei jedem Apply, idempotent). Startet das Lab NICHT.
#  - cron alle 5 Min: labctl.py autostop (Continue-Code sichern, Stopp 3 h nach Start)
#  - Box-Image bauen, wenn sich lab/box/ geändert hat oder es fehlt
set -uo pipefail
H=~/homelab/lab; D=~/lab-data
mkdir -p "$D" && chmod 700 "$D"
chmod +x "$H"/*.sh ~/homelab/ops/tools/lab-addkey.sh
( crontab -l 2>/dev/null | grep -v lab/labctl.py || true
  echo "*/5 * * * * flock -n \$HOME/lab-data/cron.lock python3 \$HOME/homelab/lab/labctl.py autostop >> \$HOME/lab-data/lab.log 2>&1"
) | crontab -
hash=$(cat "$H"/box/* | sha256sum | cut -c1-16)
if [ "$(cat "$D/.box-hash" 2>/dev/null)" != "$hash" ] || ! docker image inspect lab-box:local >/dev/null 2>&1; then
  if timeout 1500 bash "$H/dc.sh" build --pull box > "$D/build.log" 2>&1; then
    echo "$hash" > "$D/.box-hash"; echo "lab: Box-Image gebaut"
  else
    echo "⚠️ lab: Box-Build fehlgeschlagen (~/lab-data/build.log)"
  fi
fi
echo "lab ok"
