#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Beispiel für einen Einmal-Job: ops/sync/homelab-sync.sh führt jede neue Datei in jobs/<hostname>/ genau einmal aus
# (Timeout 30 Min) und legt die Ausgabe im Status-Branch status-<hostname> unter jobs/ ab.
# Regel: keine Secrets, IPs oder Personendaten ausgeben – der Status-Branch liegt im selben Repo.
uptime
docker ps --format '{{.Names}} {{.Status}}'
python3 ~/homelab/security/sentinel/sentinel.py status
