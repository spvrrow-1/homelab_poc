#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Lokaler Test des Temperatur-Alarms im Watchdog (falsches HOME, falsches vcgencmd, Sendungen in Datei).
set -uo pipefail
D=$(cd "$(dirname "$0")" && pwd); T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/home/homelab/lib"
cat > "$T/bin/vcgencmd" <<'X'
#!/bin/bash
case "$1" in measure_temp) echo "temp=$(cat $HOME/pt)'C";; get_throttled) echo "throttled=$(cat $HOME/pth)";; esac
X
cat > "$T/home/homelab/lib/hl.py" <<'X'
import sys; open(__import__("os").path.expanduser("~/sent"), "a").write(" ".join(sys.argv[1:]) + "\n---\n")
X
chmod +x "$T/bin/vcgencmd"
run() {  # pi-base-temp pi-base-throttled pi-services-temp pi-services-throttled
  echo "$1" > "$T/home/pt"; echo "$2" > "$T/home/pth"
  printf "## System\ntemp=%s'C\nthrottled=%s\n" "$3" "$4" > "$T/home/wb"
  : > "$T/home/sent"
  HOME="$T/home" PATH="$T/bin:$PATH" REMOTE_STATUS_FILE="$T/home/wb" bash "$D/watchdog.sh" --temp-only >/dev/null
  cat "$T/home/sent"
}
fail=0; ok() { if eval "$2"; then echo "ok  $1"; else echo "FAIL $1"; fail=1; fi; }
S=$(run 55.0 0x0 40.0 0x0);       ok "normal: nichts" '[ -z "$S" ]'
S=$(run 72.5 0x0 40.0 0x0);       ok "pi-base heiß: Alarm System" '[[ "$S" == *"send admin system 🌡️ pi-base zu heiß: 72.5"* ]]'
S=$(run 73.0 0x0 40.0 0x0);       ok "gleicher Zustand: kein zweiter Alarm" '[ -z "$S" ]'
S=$(run 67.0 0x0 40.0 0x0);       ok "Hysterese 67 °C: noch keine Entwarnung" '[ -z "$S" ]'
S=$(run 60.0 0x0 40.0 0x0);       ok "Entwarnung" '[[ "$S" == *"✅ pi-base: Temperatur wieder normal"* ]]'
S=$(run 60.0 0x0 50.0 0x50005);   ok "pi-services throttled" '[[ "$S" == *"pi-services: 50.0"* && "$S" == *"Unterspannung jetzt"* ]]'
S=$(run 60.0 0x0 50.0 0x50005);   ok "pi-services gleich: still" '[ -z "$S" ]'
S=$(run 60.0 0x0 75.0 0x50005);   ok "pi-services neuer Zustand (heiß)" '[[ "$S" == *"pi-services zu heiß: 75.0"* ]]'
S=$(run 60.0 0x0 45.0 0x0);       ok "pi-services Entwarnung" '[[ "$S" == *"✅ pi-services"* ]]'
: > "$T/home/sent"
O=$(HOME="$T/home" PATH="$T/bin:$PATH" REMOTE_STATUS_FILE="$T/home/wb" TEMP_LIMIT=1 bash "$D/watchdog.sh" --temp-test)
ok "Testmodus sendet nicht, zeigt Text" '[[ "$O" == *"[Test – nicht gesendet] 🌡️ pi-base zu heiß"* ]] && [ ! -s "$T/home/sent" ] && ! ls "$T/home/.homelab-state/watchdog/"temp-* >/dev/null 2>&1'
exit $fail
