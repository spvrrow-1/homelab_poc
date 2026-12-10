#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Einmalig auf pi-base mit sudo:  sudo bash ~/homelab/ops/tools/backup-perms.sh
# /srv/backup gehört bisher root -> Pi-Nutzer, damit das nächtliche Backup ohne sudo läuft.
# Übernimmt Teststände aus ~/backup-test (gleiche SSD, Hardlinks bleiben) und startet sofort einen Lauf.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "bitte so starten: sudo bash ~/homelab/ops/tools/backup-perms.sh"; exit 1; }
U=${SUDO_USER:?mit sudo starten}; H=$(getent passwd "$U" | cut -d: -f6)
install -d -m 755 /srv/backup
chown "$U:$U" /srv/backup
for d in /srv/backup/*/; do [ -d "$d" ] && chown "$U:$U" "$d"; done
for h in pi-base pi-services .staging; do
  if [ -d "$H/backup-test/$h" ] && [ -z "$(ls -A "/srv/backup/$h" 2>/dev/null)" ]; then
    rmdir "/srv/backup/$h" 2>/dev/null || true
    mv "$H/backup-test/$h" "/srv/backup/$h"
    echo "übernommen: ~/backup-test/$h -> /srv/backup/$h"
  fi
done
chown -R "$U:$U" /srv/backup
echo "== Backup-Lauf als $U"
sudo -u "$U" -H bash "$H/homelab/ops/backup/run.sh" | tail -8 || true
echo
sudo -u "$U" -H python3 "$H/homelab/ops/backup/bk.py" status
echo
echo "Fertig. Nächste Schritte: keine – das Backup läuft jede Nacht um 03:30 (Fehler kommen per Telegram ins Thema System)."
echo "Den leeren Test-Ordner kannst du entfernen:  rm -rf ~/backup-test"
