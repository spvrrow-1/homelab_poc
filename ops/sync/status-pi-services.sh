#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Zusatzzeilen für den Status-Branch status-pi-services (von homelab-sync.sh aufgerufen).
echo "## pi-services"
echo "Sentinel: $(python3 ~/homelab/security/sentinel/sentinel.py status 2>&1 | tail -1)"
