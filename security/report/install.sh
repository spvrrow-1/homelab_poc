#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Sicherheitsbericht einrichten (pi-base + pi-services). Von ops/sync/apply-<host>.sh aufgerufen, kein sudo.
# - Trivy (arm64, fest gepinnte Version + SHA256) nach ~/secreport-data/bin, DB-Cache auf der SSD
# - cron: Trivy-Scan sonntags (pi-services 16:30, pi-base 16:45), Bericht nur auf pi-base So 18:00
# Trivy v0.76.2: Sigstore-Signatur des Release-Workflows (aquasecurity/trivy, refs/tags/v0.76.2,
# signiert 05.11.2026) am 26.11.2026 geprüft. NICHT 0.69.4–0.69.6 (Supply-Chain-Angriff März 2026).
set -uo pipefail
V=0.76.2
SHA=ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3   # trivy_0.76.2_Linux-ARM64.tar.gz
D=~/secreport-data
mkdir -p $D/bin $D/cache $D/tmp && chmod 700 $D
H=$(hostname)

if [ "$(uname -m)" = aarch64 ] && [ "$(cat $D/bin/trivy.version 2>/dev/null)" != "$V" ]; then
  T=$(mktemp -d "$D/tmp/dl.XXXX")
  if curl -fsSL -m 300 -o "$T/t.tgz" "https://github.com/aquasecurity/trivy/releases/download/v$V/trivy_${V}_Linux-ARM64.tar.gz" \
     && echo "$SHA  $T/t.tgz" | sha256sum -c --quiet - \
     && tar -xzf "$T/t.tgz" -C "$T" trivy; then
    install -m 755 "$T/trivy" $D/bin/trivy && echo "$V" > $D/bin/trivy.version
    echo "trivy $V installiert"
  else
    echo "trivy: Download/Prüfsumme FEHLER – nächster Sync versucht es erneut"
  fi
  rm -rf "$T"
fi

S="\$HOME/homelab/security/report"
case "$H" in
  pi-base)  SCAN="45 16 * * 0"; REPORT="0 18 * * 0 flock -n \$HOME/secreport-data/cron-report.lock python3 $S/report.py weekly >> \$HOME/secreport-data/report.log 2>&1";;
  pi-services) SCAN="30 16 * * 0"; REPORT="";;
  *) echo "secreport: Host $H unbekannt"; exit 0;;
esac
( crontab -l 2>/dev/null | grep -v "homelab/security/report/" || true
  echo "$SCAN flock -n \$HOME/secreport-data/scan.lock python3 $S/scan.py full >> \$HOME/secreport-data/scan.log 2>&1"
  [ -n "$REPORT" ] && echo "$REPORT"
) | crontab -
# Logs klein halten
for f in $D/scan.log $D/report.log; do [ -f "$f" ] && [ "$(stat -c %s "$f")" -gt 1000000 ] && tail -c 200000 "$f" > "$f.tmp" && mv "$f.tmp" "$f"; done
echo "secreport ok ($H)"
exit 0
