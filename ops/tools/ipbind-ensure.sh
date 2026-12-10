#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# cron jede Minute (pi-base): startet Container, deren Port nur an der Tailscale-IP veröffentlicht ist, sobald die IP da ist.
# Startet Docker beim Booten vor Tailscale, scheitert der Start (Bind-Fehler) und Docker versucht es nie wieder;
# restart: unless-stopped hilft da nicht.
#   ipbind-ensure.sh <Tailscale-IP> <container>...
# Legt nichts an (das macht der Apply), startet nur vorhandene, gestoppte Container.
# Bewusst aus lassen: touch ~/.homelab-state/ipbind/<container>.aus   (wieder an: rm …)
set -uo pipefail
[ $# -ge 2 ] || { echo "Nutzung: ipbind-ensure.sh <IP> <container>..."; exit 2; }
IP=$1; shift
[[ "$IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "keine IPv4-Adresse: $IP"; exit 2; }
S=${IPBIND_STATE:-$HOME/.homelab-state/ipbind}; mkdir -p "$S"
# kein grep -q: bricht die Pipe ab, mit pipefail wird daraus ein Fehler
if ! ip -4 addr show 2>/dev/null | grep -F "inet $IP/" >/dev/null; then
  [ -f "$S/wait-ip" ] || { echo "$(date '+%F %T') warte auf Tailscale-IP $IP"; touch "$S/wait-ip"; }
  exit 0
fi
rm -f "$S/wait-ip"
for c in "$@"; do
  [ -f "$S/$c.aus" ] && continue
  st=$(docker inspect -f '{{.State.Status}}' "$c" 2>/dev/null) || continue
  case "$st" in running|restarting|paused|removing) continue;; esac
  echo "$(date '+%F %T') $c: $st -> starte"
  docker start "$c" 2>&1 | tail -1
done
exit 0
