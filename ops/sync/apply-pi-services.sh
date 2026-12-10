#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# pi-services: spielt den aktuellen Stand ein (von homelab-sync.sh nach jeder Änderung an main aufgerufen).
# Auf diesem Pi laufen in der privaten Version eigene App-Container; hier nur die Homelab-Teile.
set -euo pipefail
# Admin-Bot (pi-base) darf per SSH NUR ops/admin/agent.sh ausführen (Forced Command).
PUB=$(cat ~/homelab/ops/admin/admin_key.pub 2>/dev/null || true)
if [ -n "$PUB" ]; then
  mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys
  grep -v "adminbot@pi-base" ~/.ssh/authorized_keys > ~/.ssh/ak.tmp || true
  echo "command=\"bash ~/homelab/ops/admin/agent.sh\",restrict $PUB" >> ~/.ssh/ak.tmp
  mv ~/.ssh/ak.tmp ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
  echo "admin-key ok"
fi
# Backup: pi-base holt nachts ~/backup-staging ab – dieser Schlüssel darf NUR lesend rsyncen (rrsync -ro).
BPUB=$(cat ~/homelab/ops/backup/backup_key.pub 2>/dev/null || true)
if [ -n "$BPUB" ]; then
  RR=$(command -v rrsync || echo /usr/bin/rrsync)
  mkdir -p ~/.ssh ~/backup-staging && chmod 700 ~/.ssh ~/backup-staging && touch ~/.ssh/authorized_keys
  grep -v "backup@pi-base" ~/.ssh/authorized_keys > ~/.ssh/ak.tmp || true
  echo "command=\"$RR -ro $HOME/backup-staging\",restrict $BPUB" >> ~/.ssh/ak.tmp
  mv ~/.ssh/ak.tmp ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
  echo "backup-key ok"
fi
bash ~/homelab/ops/backup/install-pi-services.sh || echo "backup-staging FEHLER"
bash ~/homelab/security/sentinel/install.sh || echo "sentinel FEHLER"
# Sicherheitsbericht: Trivy-Scan So 16:30, pi-base holt das Ergebnis über agent.sh secscan
bash ~/homelab/security/report/install.sh || echo "secreport FEHLER"
bash ~/homelab/ops/healthcheck/install.sh || echo "healthcheck FEHLER"
echo ok
