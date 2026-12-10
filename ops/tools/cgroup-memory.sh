#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# RAM-Limits für Docker aktivieren (Raspberry-Pi-Kernel hat die Memory-cgroup standardmäßig aus).
#   sudo bash ~/homelab/ops/tools/cgroup-memory.sh   -> danach: sudo reboot
# Hängt "cgroup_enable=memory cgroup_memory=1" an die (einzeilige) cmdline.txt an. Idempotent, mit Sicherung.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Bitte mit sudo: sudo bash ~/homelab/ops/tools/cgroup-memory.sh"; exit 1; }
F=/boot/firmware/cmdline.txt; [ -f "$F" ] || F=/boot/cmdline.txt
[ -f "$F" ] || { echo "❌ cmdline.txt nicht gefunden. Nichts geändert."; exit 1; }
[ "$(grep -c . "$F")" -le 1 ] || { echo "❌ $F hat mehrere Zeilen – bitte von Hand prüfen. Nichts geändert."; exit 1; }
if grep -qw 'cgroup_enable=memory' "$F" && grep -qw 'cgroup_memory=1' "$F"; then
  echo "✅ schon eingetragen in $F"
else
  cp -a "$F" "$F.bak-$(date +%Y%m%d%H%M)"
  sed -i '1 s/[[:space:]]*$/ cgroup_enable=memory cgroup_memory=1/' "$F"
  echo "✅ eingetragen (Sicherung: $F.bak-*)"
fi
echo "Aktuell: $(cat "$F")"
echo
echo "Nächste Schritte:"
echo "  • sudo reboot"
echo "  • danach prüfen: docker info 2>&1 | grep -i 'memory limit'   (keine Ausgabe = ok)"
