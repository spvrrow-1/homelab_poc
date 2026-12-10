#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Alle 5 Min (cron) auf pi-base: prüft, ob pi-services noch abgleicht (Status-Branch jünger als 3 h), und
# meldet Temperatur/Drosselung von pi-base + pi-services. Meldungen: Admin-Bot ins Gruppen-Thema System
# (Fallback Privatchat). Token/Chat-ID nur lokal in ~/.config/homelab/*.env (nie im Repo).
#   bash watchdog.sh --temp-test   nur Temperaturteil, sendet nichts, ändert keinen Zustand
#                                  (TEMP_LIMIT=1 ... simuliert einen Alarm)
#   bash watchdog.sh --temp-only   nur Temperaturteil, echt (für Tests: services/pi-base/test_watchdog.sh)
set -uo pipefail
TEST=0; ONLY=0
case "${1:-}" in --temp-test) TEST=1; ONLY=1;; --temp-only) ONLY=1;; esac
STATE=~/.homelab-state/watchdog; mkdir -p "$STATE"
send() { python3 ~/homelab/lib/hl.py send admin system "$1" >/dev/null 2>&1; }
check() {  # name, command
  local name=$1; shift
  if "$@" >/dev/null 2>&1; then
    [ -f "$STATE/$name.down" ] && { send "✅ $name wieder ok"; rm -f "$STATE/$name.down"; }
    rm -f "$STATE/$name.fail"
  else
    n=$(( $(cat "$STATE/$name.fail" 2>/dev/null || echo 0) + 1 )); echo $n > "$STATE/$name.fail"
    # erst nach 2 Fehlversuchen in Folge (10 Min) melden, nur einmal
    [ $n -ge 2 ] && [ ! -f "$STATE/$name.down" ] && { send "🔴 $name gestört (seit ~10 Min)"; touch "$STATE/$name.down"; }
  fi
}
REF=status-pi-services
fetch_status() { GIT_SSH_COMMAND="ssh -i ~/.ssh/homelab_deploy -o IdentitiesOnly=yes" \
  git -C ~/homelab fetch -q origin "+refs/heads/$REF:refs/remotes/origin/$REF"; }
status_fresh() {  # Status-Branch von pi-services jünger als 3 h?
  fetch_status || return 1
  local ts; ts=$(git -C ~/homelab log -1 --format=%ct refs/remotes/origin/$REF 2>/dev/null || echo 0)
  [ $(( $(date +%s) - ts )) -lt 10800 ]
}
if [ $ONLY = 0 ]; then
# Status-Bericht von pi-services älter als 3 h = Abgleich/Pi hängt.
# Eigener Ref statt FETCH_HEAD: homelab-sync läuft zur selben Minute und überschreibt FETCH_HEAD mit main
# (dann zählte das Alter des letzten main-Commits -> Fehlalarm, sobald 3 h niemand committet hat).
check "pi-services-Abgleich" status_fresh
fi

# ---------- Temperatur-Alarm (Admin-Bot, Thema System) ----------
LIMIT=${TEMP_LIMIT:-70}; CLEAR=${TEMP_CLEAR:-65}   # Alarm über LIMIT °C, Entwarnung erst unter CLEAR (kein Flattern)
TSTATE=$STATE
if [ $TEST = 1 ]; then TSTATE=$(mktemp -d); cp "$STATE"/temp-* "$TSTATE"/ 2>/dev/null; fi
admin_send() {
  if [ $TEST = 1 ]; then echo "[Test – nicht gesendet] $1"; return 0; fi
  python3 ~/homelab/lib/hl.py send admin system "$1" >/dev/null 2>&1
}
decode() {  # get_throttled-Bits -> Klartext
  local v=$(( $1 )) o=""
  (( v & 0x1 )) && o+="Unterspannung jetzt, "; (( v & 0x2 )) && o+="Takt gedrosselt jetzt, "
  (( v & 0x4 )) && o+="gedrosselt jetzt, ";     (( v & 0x8 )) && o+="Temperaturgrenze jetzt, "
  (( v & 0x10000 )) && o+="Unterspannung seit Boot, "; (( v & 0x20000 )) && o+="Takt gedrosselt seit Boot, "
  (( v & 0x40000 )) && o+="gedrosselt seit Boot, ";     (( v & 0x80000 )) && o+="Temperaturgrenze seit Boot, "
  echo "${o%, }"
}
gt() { awk -v a="$1" -v b="$2" 'BEGIN{exit !(a+0 > b+0)}'; }
temp_check() {  # host, temp, throttled, hinweis
  local host=$1 t=$2 th=$3 note=$4 f="$TSTATE/temp-$1" old new="" msg
  old=$(cat "$f" 2>/dev/null || true)
  if gt "$t" "$LIMIT" || { [[ "$old" == hot* ]] && ! gt "$CLEAR" "$t"; }; then new=hot; fi
  [ "$th" != "0x0" ] && new="${new:+$new,}throttled=$th"
  if [ -n "$new" ] && [ "$new" != "$old" ]; then
    if [[ "$new" == hot* ]]; then msg="🌡️ $host zu heiß: $t °C (Grenze $LIMIT °C)"; else msg="🌡️ $host: $t °C"; fi
    [ "$th" != "0x0" ] && msg+=$'\n'"⚠️ throttled=$th: $(decode "$th")"
    [ -n "$note" ] && msg+=$'\n'"$note"
    admin_send "$msg" && echo "$new" > "$f"
  elif [ -z "$new" ] && [ -n "$old" ]; then
    admin_send "✅ $host: Temperatur wieder normal ($t °C, throttled=0x0)" && rm -f "$f"
  fi
  echo "$host: temp=$t throttled=$th zustand=${new:-normal} (vorher ${old:-normal})"
}
# pi-base lokal
PT=$(vcgencmd measure_temp 2>/dev/null | sed -n "s/^temp=\([0-9.]*\).*/\1/p")
PTH=$(vcgencmd get_throttled 2>/dev/null | sed -n 's/^throttled=//p')
if [ -n "$PT" ] && [ -n "$PTH" ]; then temp_check pi-base "$PT" "$PTH" ""; else echo "pi-base: vcgencmd liefert nichts"; fi
# pi-services aus dem Status-Bericht (Ref holt der Abgleich-Check oben; im Test hier selbst holen)
if [ $TEST = 1 ]; then fetch_status 2>/dev/null; fi
if [ -n "${REMOTE_STATUS_FILE:-}" ]; then WS=$(cat "$REMOTE_STATUS_FILE"); WAGE=0
else
  WS=$(git -C ~/homelab show origin/$REF:STATUS.md 2>/dev/null)
  WAGE=$(( $(date +%s) - $(git -C ~/homelab log -1 --format=%ct refs/remotes/origin/$REF 2>/dev/null || echo 0) ))
fi
WT=$(sed -n "s/^temp=\([0-9.]*\).*/\1/p" <<<"$WS" | head -1)
WTH=$(sed -n 's/^throttled=//p' <<<"$WS" | head -1)
if [ -z "$WT" ] || [ -z "$WTH" ]; then echo "pi-services: keine temp=/throttled=-Zeilen im Status"
elif [ "$WAGE" -gt 10800 ]; then echo "pi-services: Status älter als 3 h – übersprungen (meldet der Abgleich-Check)"
else temp_check pi-services "$WT" "$WTH" ""; fi
[ $TEST = 1 ] && rm -rf "$TSTATE"
exit 0
