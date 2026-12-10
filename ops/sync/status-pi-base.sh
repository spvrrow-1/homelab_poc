#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Zusatzzeilen für den Status-Branch status-pi-base (von homelab-sync.sh aufgerufen).
echo "## pi-base"
echo "Root: $(findmnt -no SOURCE /)"
echo "Tailscale: $(tailscale status --self --peers=false >/dev/null 2>&1 && echo verbunden || echo aus)"
echo "$(python3 ~/homelab/ops/backup/bk.py status 2>&1 | tail -1)"
echo "$(python3 ~/homelab/ops/backup/offsite.py status 2>&1 | tail -1) · Healthcheck: $(bash ~/homelab/ops/healthcheck/hc.sh --dry 2>&1 | tr '\n' ' ')"
echo "Signaturprüfung main: Modus $(cat ~/.homelab-state/verify-mode 2>/dev/null || echo warn) · $(grep -i "signatur" ~/.homelab-state/sync.log 2>/dev/null | tail -1 | cut -c1-120)"
echo "Watchdog: $(ls ~/.homelab-state/watchdog/*.down 2>/dev/null | xargs -rn1 basename || echo alles ok)"
echo "Adminbot: $(pgrep -f "python3 .*adminbot.py" >/dev/null && echo läuft || echo aus) · Key: $(ls ~/.ssh/admin_pi_services.pub >/dev/null 2>&1 && echo ok || echo fehlt) · Power: $(sudo -n -l /usr/sbin/reboot >/dev/null 2>&1 && echo ok || echo fehlt)"
echo "Security: Bot $(pgrep -f "python3 .*homelab/security/radar/bot.py" >/dev/null && echo läuft || echo aus) · $(python3 ~/homelab/security/radar/radar.py status 2>/dev/null)"
echo "Sentinel: $(python3 ~/homelab/security/sentinel/sentinel.py status 2>&1 | tail -1)"
