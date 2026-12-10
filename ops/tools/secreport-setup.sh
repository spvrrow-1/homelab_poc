#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Einmal je Pi mit sudo (für den Sicherheitsbericht):   sudo bash ~/homelab/ops/tools/secreport-setup.sh
#  1) der Pi-Nutzer darf das System-Journal lesen (SSH-Logins/Fehlversuche) -> Gruppe systemd-journal
#  2) Paketlisten täglich auffrischen (nur Listen, installiert NICHTS automatisch)
#  3) Paketlisten jetzt einmal auffrischen
# Idempotent, ändert sonst nichts.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Bitte mit sudo: sudo bash ~/homelab/ops/tools/secreport-setup.sh"; exit 1; }
U=${SUDO_USER:?mit sudo starten}
if id -nG "$U" | grep -qw -e systemd-journal -e adm; then
  echo "✅ $U kann das Journal schon lesen"
else
  usermod -aG systemd-journal "$U" && echo "✅ $U ist jetzt in systemd-journal (gilt ab der nächsten Anmeldung/cron-Lauf)"
fi
F=/etc/apt/apt.conf.d/20secreport
if grep -qs 'Update-Package-Lists "1"' /etc/apt/apt.conf.d/* 2>/dev/null && ! [ -f $F ]; then
  echo "✅ tägliches Listen-Update ist schon eingestellt"
else
  printf 'APT::Periodic::Update-Package-Lists "1";\n' > $F && echo "✅ $F: Paketlisten täglich auffrischen"
fi
apt-get update -qq && echo "✅ Paketlisten aufgefrischt"
echo
echo "Nächste Schritte:"
echo "  • auf dem anderen Pi dasselbe: sudo bash ~/homelab/ops/tools/secreport-setup.sh"
echo "  • offene Updates ansehen:     apt list --upgradable"
echo "  • Bericht im Admin-Bot:       /sicherheit"
