#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Startet einen Bot nur neu, wenn sich sein Code geändert hat (sonst würde jeder Merge alle Bots
# ~1 Min lahmlegen -> Telegram-Buttons „drehen“ ohne Reaktion).
#   restart-if-changed.sh <name> <pkill-muster> <datei>...
set -uo pipefail
name="$1"; pat="$2"; shift 2
mkdir -p ~/.cache/homelab
new=$(cat "$@" ~/homelab/lib/*.py 2>/dev/null | sha256sum | cut -c1-16)
old=$(cat ~/.cache/homelab/"$name".sha 2>/dev/null || true)
if [ "$new" != "$old" ]; then
  # nicht sich selbst/den Aufrufer treffen (deren Kommandozeile enthält das Muster ebenfalls)
  pgrep -f "$pat" | grep -vx -e "$$" -e "$PPID" | xargs -r kill 2>/dev/null || true
  echo "$new" > ~/.cache/homelab/"$name".sha
  echo "$name|$pat" >> ~/.cache/homelab/restarted   # apply-pi-base meldet „läuft“/„fertig“
  echo "$name: Code geändert -> neu gestartet"
else
  echo "$name: unverändert, läuft weiter"
fi
