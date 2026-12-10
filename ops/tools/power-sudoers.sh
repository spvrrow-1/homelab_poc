#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Einmal pro Pi: erlaubt dem Admin-Bot NUR Neustart/Herunterfahren ohne Passwort.
#   sudo bash ~/homelab/ops/tools/power-sudoers.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Bitte mit sudo starten: sudo bash ~/homelab/ops/tools/power-sudoers.sh"; exit 1; }
F=/etc/sudoers.d/homelab-power
U=${SUDO_USER:?mit sudo starten}
echo "$U ALL=(root) NOPASSWD: /usr/sbin/reboot, /usr/sbin/poweroff" > "$F"
chmod 440 "$F"
if visudo -cf "$F" >/dev/null; then
  echo "✅ $(hostname): Admin-Bot darf jetzt neu starten/herunterfahren (sonst nichts)."
else
  rm -f "$F"; echo "❌ Prüfung fehlgeschlagen, nichts geändert."; exit 1
fi
