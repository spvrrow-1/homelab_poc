#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Offsite-Backup (pi-base, cron So 04:15): neuester lokaler Stand beider Pis aus /srv/backup verschlüsselt
# mit restic nach Backblaze B2 (S3-API). Danach forget/prune (7 täglich, 8 wöchentlich, 12 monatlich) und
# restic check mit 5 % der Daten. Ergebnis per Telegram (Admin-Bot, Thema System), Fehler als ⚠️.
# Ergänzt das nächtliche Backup (ops/backup/run.sh) nur – ändert dort nichts, liest /srv/backup nur.
#
#   offsite.sh           Lauf (cron)
#   offsite.sh --init    Repo anlegen, falls noch keins da ist (von ops/tools/setsecret-offsite.sh)
#   offsite.sh --check   nur anzeigen: Secrets da?, restic da?, welche Stände, Temperatur (kein Netz)
#
# Ohne ~/.config/homelab/b2.env + restic.env: macht nichts, meldet das einmal.
# Last: nice 19, ionice best-effort 7, GOMAXPROCS=2, Upload/Download begrenzt, wartet bei > 70 °C,
# bricht bei > 80 °C ab. Secrets nur über Umgebung an restic, Ausgaben laufen durch `offsite.py scrub`.
# Umgebung (Tests): OFFSITE_CONF, OFFSITE_DATA, BACKUP_ROOT, OFFSITE_NOTIFY=0, OFFSITE_TEMP_FILE,
#   OFFSITE_TEMP_WAIT (Sek. je Warteschritt), OFFSITE_LIMIT_UP / _DOWN (KiB/s), RESTIC (Programm)
set -uo pipefail
D=$(cd "$(dirname "$0")" && pwd)
MODE=${1:-run}
CONF=${OFFSITE_CONF:-$HOME/.config/homelab}
DATA=${OFFSITE_DATA:-$HOME/backup-data}
ROOT=${BACKUP_ROOT:-/srv/backup}
export OFFSITE_DATA=$DATA
RESTIC=${RESTIC:-restic}
UP=${OFFSITE_LIMIT_UP:-1000}          # KiB/s ≈ 8 Mbit/s
DOWN=${OFFSITE_LIMIT_DOWN:-2500}
TEMP_FILE=${OFFSITE_TEMP_FILE:-/sys/class/thermal/thermal_zone0/temp}
TEMP_MAX=${OFFSITE_TEMP_MAX:-70}      # wie Temperatur-Alarm im Watchdog
TEMP_ABORT=${OFFSITE_TEMP_ABORT:-80}
WAIT=${OFFSITE_TEMP_WAIT:-300}
PY="python3 $D/offsite.py"
LOG=$DATA/offsite.log
mkdir -p "$DATA" && chmod 700 "$DATA"

log() { echo "$(date '+%F %T') $*"; }
val() { sed -n "s/^$1=//p" "$2" 2>/dev/null | head -1; }
notify() {
  if [ "${OFFSITE_NOTIFY:-1}" = 1 ]; then python3 "$D/bk.py" notify "$1" >/dev/null; else log "TG: $1"; fi
}
once() {   # once <marker> <text>: Hinweis nur einmal senden
  local m=$DATA/.offsite-$1
  [ -e "$m" ] && return 0
  notify "$2" && touch "$m"
}
temp() { [ -r "$TEMP_FILE" ] && awk '{printf "%d", $1/1000}' "$TEMP_FILE" 2>/dev/null; }

B2=$CONF/b2.env; RP=$CONF/restic.env
KID=$(val B2_KEY_ID "$B2"); KEY=$(val B2_APP_KEY "$B2"); BUCKET=$(val B2_BUCKET "$B2"); EP=$(val B2_S3_ENDPOINT "$B2")
PASS=$(val RESTIC_PASSWORD "$RP")
missing=""
[ -n "$KID" ] && [ -n "$KEY" ] && [ -n "$BUCKET" ] && [ -n "$EP" ] || missing=b2
[ -n "$PASS" ] || missing="${missing:+$missing }restic"
have_restic=1; command -v "$RESTIC" >/dev/null 2>&1 || have_restic=0

stands() {   # neuester Datumsordner je Host
  local h p
  for h in pi-base pi-services; do
    p=$(ls -1d "$ROOT/$h"/[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] 2>/dev/null | sort | tail -1)
    [ -n "$p" ] && echo "$p"
  done
}

if [ "$MODE" = --check ]; then
  echo "b2: $([[ " $missing " == *" b2 "* ]] && echo fehlt || echo "ok (Bucket $BUCKET)")"
  echo "restic-Passwort: $([[ " $missing " == *" restic "* ]] && echo fehlt || echo ok)"
  echo "restic: $([ $have_restic = 1 ] && "$RESTIC" version 2>/dev/null | head -1 || echo "fehlt -> sudo apt install -y restic")"
  echo "Temperatur: $(temp || echo ?) °C (Start bis $TEMP_MAX °C, Abbruch ab $TEMP_ABORT °C)"
  echo "Stände für den nächsten Lauf:"; stands | while read -r s; do echo "  $s ($(du -sh "$s" 2>/dev/null | cut -f1))"; done
  echo "Status: $($PY status)"
  exit 0
fi

# ---- inaktiv, solange Secrets/restic fehlen (einmal melden, sonst still)
if [ -n "$missing" ]; then
  log "inaktiv: fehlt $missing"
  $PY record "" "nicht eingerichtet ($missing)"
  if [[ " $missing " == *" b2 "* ]]; then once unconfigured-b2 "B2 nicht eingerichtet: bash ~/homelab/ops/tools/setsecret.sh b2"
  else once unconfigured-restic "Offsite-Backup: Restic-Passwort fehlt: bash ~/homelab/ops/tools/setsecret.sh restic"; fi
  exit 0
fi
rm -f "$DATA"/.offsite-unconfigured-*
if [ $have_restic = 0 ]; then
  log "inaktiv: restic fehlt"
  $PY record "" "restic fehlt (sudo apt install -y restic)"
  once no-restic "Offsite-Backup: restic fehlt: sudo apt install -y restic"
  exit 0
fi
rm -f "$DATA/.offsite-no-restic"

export AWS_ACCESS_KEY_ID=$KID AWS_SECRET_ACCESS_KEY=$KEY RESTIC_PASSWORD=$PASS
export RESTIC_REPOSITORY="s3:${EP%/}/$BUCKET" GOMAXPROCS=${GOMAXPROCS:-2}
export SCRUB_1=$KID SCRUB_2=$KEY SCRUB_3=$PASS
# R <args>: restic schonend, Ausgabe (ge-scrubbt) nach $OUT
OUT=$DATA/.offsite-out
R() {
  nice -n 19 ionice -c2 -n7 "$RESTIC" -o s3.connections=2 --limit-upload "$UP" --limit-download "$DOWN" "$@" \
    > "$OUT.raw" 2>&1
  local rc=$?
  $PY scrub < "$OUT.raw" > "$OUT"; rm -f "$OUT.raw"
  return $rc
}
short() { (grep -iE 'fatal|error|denied|invalid|unable|wrong|not found|fehl' "$OUT" || tail -2 "$OUT") | head -2 | tr '\n' ' ' | cut -c1-250; }

ensure_repo() {
  if R cat config; then echo vorhanden; return 0; fi
  if grep -qiE 'wrong password|no key found' "$OUT"; then echo "Passwort passt nicht zum Repo"; return 1; fi
  if grep -qiE 'does not exist|is there a repository|unable to open config' "$OUT"; then
    R init && { echo "neu angelegt"; return 0; }
  fi
  echo "nicht erreichbar: $(short)"; return 1
}

if [ "$MODE" = --init ]; then
  r=$(ensure_repo); rc=$?
  echo "Repo $RESTIC_REPOSITORY: $r"
  exit $rc
fi

# ---- Lauf
exec 8>"$DATA/offsite.lock"
flock -w 7200 8 || { log "anderer Offsite-Lauf hängt"; exit 1; }
flock -w 3600 "$DATA/run.lock" true 2>/dev/null || true     # nächtliches Backup erst fertig werden lassen
T0=$(date +%s)
log "Start Offsite -> $RESTIC_REPOSITORY"
fail() {
  log "FEHLER $*"
  $PY record 0 "$*"
  notify "⚠️ Offsite-Backup FEHLER: $*"
  exit 1
}

for i in 1 2 3 4 5 6 7; do
  t=$(temp); [ -z "$t" ] || [ "$t" -le "$TEMP_MAX" ] && break
  [ $i = 7 ] && fail "übersprungen, Pi zu heiß ($t °C)"
  log "zu heiß ($t °C), warte"; sleep "$WAIT"
done

mapfile -t S < <(stands)
[ ${#S[@]} -gt 0 ] || fail "keine lokalen Stände unter $ROOT"
warn=()
for s in "${S[@]}"; do
  age=$(( ( $(date +%s) - $(date -d "$(basename "$s")" +%s) ) / 86400 ))
  [ "$age" -le 2 ] || warn+=("$(basename "$(dirname "$s")") lokal $age Tage alt")
done

r=$(ensure_repo) || fail "Repo: $r"
log "Repo: $r"
R unlock || true

# Temperatur-Wächter: über TEMP_ABORT -> restic sauber anhalten (SIGINT gibt Locks frei)
HOT=$DATA/.offsite-hot; rm -f "$HOT"
( trap 'exit 0' TERM
  while sleep "${OFFSITE_GUARD_EVERY:-30}" & wait $!; do t=$(temp); if [ -n "$t" ] && [ "$t" -ge "$TEMP_ABORT" ]; then
    echo "$t" > "$HOT"; pkill -INT -u "$(id -u)" -x "$(basename "$RESTIC")"; break; fi; done ) >/dev/null 2>&1 8>&- &
GUARD=$!
trap 'pkill -P $GUARD 2>/dev/null; kill $GUARD 2>/dev/null' EXIT

R backup --json --host pi-base --tag homelab "${S[@]}"; rc=$?
cp "$OUT" "$DATA/offsite-last.json"
[ -s "$HOT" ] && fail "abgebrochen, Pi zu heiß ($(cat "$HOT") °C)"
# Exit 3 = einzelne Dateien nicht lesbar, Snapshot steht trotzdem
if [ $rc -eq 3 ]; then warn+=("einzelne Dateien nicht lesbar"); elif [ $rc -ne 0 ]; then fail "backup: $(short)"; fi
read -r SID ADDED NFILES TOTAL _ < <($PY summary "$DATA/offsite-last.json") || fail "backup: keine Zusammenfassung"
log "Snapshot $SID: +$ADDED, $NFILES neu/geändert von $TOTAL Dateien"

R forget --group-by host,tags --tag homelab --keep-daily 7 --keep-weekly 8 --keep-monthly 12 --prune \
  || fail "forget/prune: $(short)"
R snapshots --json --tag homelab && NS=$(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1]))))' "$OUT" 2>/dev/null)
R check --read-data-subset=5% || fail "check: $(short)"
[ -s "$HOT" ] && fail "abgebrochen, Pi zu heiß ($(cat "$HOT") °C)"

MIN=$(( ( $(date +%s) - T0 + 59 ) / 60 ))
msg="💾 Offsite B2: Snapshot $SID · +${ADDED/_/ } hochgeladen · ${NS:-?} Snapshots · Prüfung 5 % ok · $MIN Min"
[ ${#warn[@]} -eq 0 ] || msg="⚠️ $msg"$'\n'"$(printf '• %s\n' "${warn[@]}")"
log "${msg//$'\n'/ | }"
$PY record 1 "Snapshot $SID, +${ADDED/_/ }, ${NS:-?} Snapshots${warn:+, Hinweise: ${warn[*]}}"
notify "$msg"
exit 0
