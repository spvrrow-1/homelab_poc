#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# docker compose fürs Lab:  bash ~/homelab/lab/dc.sh ps | logs -f juice-shop | build box
# Legt beim ersten Aufruf das DVWA-DB-Passwort (zufällig, nur lokal) in ~/.config/homelab/lab.env an.
set -uo pipefail
C=~/.config/homelab; E="$C/lab.env"
if ! grep -q '^LAB_DVWA_DB_PASSWORD=.' "$E" 2>/dev/null; then
  mkdir -p "$C" && chmod 700 "$C"
  ( umask 077; echo "LAB_DVWA_DB_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_hex(16))')" >> "$E" )
fi
chmod 600 "$E"
[ -f "$C/homelab.env" ] && . "$C/homelab.env"
export LAB_BIND="${LAB_BIND:-${PI_BASE_TS_IP:-}}"   # Port 2222 der Box nur auf der Tailscale-IP
exec docker compose -p lab --env-file "$E" -f "$(dirname "$(readlink -f "$0")")/docker-compose.yml" "$@"
