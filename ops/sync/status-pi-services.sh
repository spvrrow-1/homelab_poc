#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Zusatzzeilen für den Status-Branch status-pi-services (von homelab-sync.sh aufgerufen).
echo "## pi-services"
echo "Sentinel: $(python3 ~/homelab/security/sentinel/sentinel.py status 2>&1 | tail -1)"
echo "Healthcheck: $(bash ~/homelab/ops/healthcheck/hc.sh --dry 2>&1 | tr '\n' ' ')"
echo "Signaturprüfung main: Modus $(cat ~/.homelab-state/verify-mode 2>/dev/null || echo warn) · $(grep -i "signatur" ~/.homelab-state/sync.log 2>/dev/null | tail -1 | cut -c1-120)"
