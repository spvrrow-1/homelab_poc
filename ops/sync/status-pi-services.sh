#!/usr/bin/env bash
# Zusatzzeilen für den Status-Branch status-pi-services (von homelab-sync.sh aufgerufen).
echo "## pi-services"
echo "Sentinel: $(python3 ~/homelab/security/sentinel/sentinel.py status 2>&1 | tail -1)"
