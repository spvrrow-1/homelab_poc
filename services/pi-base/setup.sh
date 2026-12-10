#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# pi-base: Infrastruktur-Pi (Backups, Monitoring, Tailscale).
# Idempotent: läuft auf microSD und morgen nochmal auf der SSD -> gleicher Stand, kein Klonen nötig.
set -euo pipefail
cd "$(dirname "$0")"

U="${SUDO_USER:-$USER}"; H=$(getent passwd "$U" | cut -d: -f6)
echo "== SSH-Schlüssel für $U (Public Keys aus authorized_keys.local neben diesem Skript, nicht im Repo)"
install -d -m 700 -o "$U" -g "$U" "$H/.ssh"; touch "$H/.ssh/authorized_keys"
if [ -f authorized_keys.local ]; then
  while IFS= read -r k; do
    [ -n "$k" ] && [ "${k#\#}" = "$k" ] || continue
    grep -qF "${k% *}" "$H/.ssh/authorized_keys" || echo "$k" >> "$H/.ssh/authorized_keys"
  done < authorized_keys.local
fi
chown "$U:$U" "$H/.ssh/authorized_keys"; chmod 600 "$H/.ssh/authorized_keys"

echo "== System"
sudo apt-get update -q
sudo DEBIAN_FRONTEND=noninteractive apt-get -y -q full-upgrade
sudo DEBIAN_FRONTEND=noninteractive apt-get -y -q install curl git rsync unattended-upgrades
sudo dpkg-reconfigure -f noninteractive unattended-upgrades

echo "== Docker"
command -v docker >/dev/null || curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$U"

echo "== Tailscale"
command -v tailscale >/dev/null || curl -fsSL https://tailscale.com/install.sh | sudo sh

echo "== Boot-Reihenfolge: USB/SSD zuerst, dann microSD"
sudo raspi-config nonint do_boot_order B2 || echo "WARN: Boot-Reihenfolge nicht gesetzt"
sudo rpi-eeprom-update -a || true

echo "== Backup-Ziel (noch kein Sync)"
sudo mkdir -p /srv/backup/pi-base /srv/backup/pi-services
sudo chown -R "$U:$U" /srv/backup

echo "== Dienste"
sudo docker compose -f docker-compose.yml up -d

echo "== Tailscale verbinden (Link öffnen und bestätigen, falls einer erscheint)"
sudo tailscale up --ssh=false || true
tailscale ip -4 || true
echo "fertig – bitte einmal abmelden/neu verbinden, damit die docker-Gruppe greift"
