#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Restore-Test (pi-base, cron vierteljährlich 1.1./1.4./1.7./1.10. 05:40): neuesten B2-Snapshot in ein
# Temp-Verzeichnis zurückspielen und prüfen – MANIFEST vollständig, Größen, SQLite integrity_check
# (bk.py verify) und 20 Stichproben je Stand bitgleich mit dem lokalen Original. Ergebnis per Telegram.
# Ändert nichts an /srv/backup und am Repo (nur lesen). Ohne Secrets/restic: still (offsite.sh meldet das).
#   offsite-restore-test.sh
# Umgebung wie offsite.sh (OFFSITE_CONF, OFFSITE_DATA, OFFSITE_NOTIFY=0, RESTIC, OFFSITE_LIMIT_DOWN)
set -uo pipefail
D=$(cd "$(dirname "$0")" && pwd)
CONF=${OFFSITE_CONF:-$HOME/.config/homelab}
DATA=${OFFSITE_DATA:-$HOME/backup-data}
export OFFSITE_DATA=$DATA
RESTIC=${RESTIC:-restic}
DOWN=${OFFSITE_LIMIT_DOWN:-2500}
PY="python3 $D/offsite.py"
mkdir -p "$DATA" && chmod 700 "$DATA"
log() { echo "$(date '+%F %T') $*"; }
val() { sed -n "s/^$1=//p" "$2" 2>/dev/null | head -1; }
notify() {
  if [ "${OFFSITE_NOTIFY:-1}" = 1 ]; then python3 "$D/bk.py" notify "$1" >/dev/null; else log "TG: $1"; fi
}
KID=$(val B2_KEY_ID "$CONF/b2.env"); KEY=$(val B2_APP_KEY "$CONF/b2.env"); BUCKET=$(val B2_BUCKET "$CONF/b2.env")
EP=$(val B2_S3_ENDPOINT "$CONF/b2.env"); PASS=$(val RESTIC_PASSWORD "$CONF/restic.env")
if [ -z "$KID" ] || [ -z "$KEY" ] || [ -z "$BUCKET" ] || [ -z "$EP" ] || [ -z "$PASS" ] || ! command -v "$RESTIC" >/dev/null; then
  log "Restore-Test: Offsite nicht eingerichtet – nichts zu tun"; exit 0
fi
export AWS_ACCESS_KEY_ID=$KID AWS_SECRET_ACCESS_KEY=$KEY RESTIC_PASSWORD=$PASS GOMAXPROCS=${GOMAXPROCS:-2}
export RESTIC_REPOSITORY="s3:${EP%/}/$BUCKET" SCRUB_1=$KID SCRUB_2=$KEY SCRUB_3=$PASS
OUT=$DATA/.restore-out
R() {
  nice -n 19 ionice -c2 -n7 "$RESTIC" -o s3.connections=2 --limit-download "$DOWN" "$@" > "$OUT.raw" 2>&1
  local rc=$?; $PY scrub < "$OUT.raw" > "$OUT"; rm -f "$OUT.raw"; return $rc
}
short() { (grep -iE 'fatal|error|denied|invalid|unable|wrong|not found' "$OUT" || tail -2 "$OUT") | head -2 | tr '\n' ' ' | cut -c1-250; }
TMP=
fail() { log "FEHLER $*"; notify "⚠️ Restore-Test B2 FEHLER: $*"; exit 1; }
exec 8>"$DATA/offsite.lock"
flock -w 7200 8 || fail "Offsite-Lauf blockiert seit 2 h"
# auf der SSD (nicht /tmp = RAM), nur für den Besitzer lesbar; immer aufräumen
TMP=$(mktemp -d "$DATA/restore-test.XXXXXX") && chmod 700 "$TMP" || fail "kein Temp-Verzeichnis"
trap 'rm -rf "$TMP" "$OUT"' EXIT
T0=$(date +%s)
log "Start Restore-Test <- $RESTIC_REPOSITORY"

R snapshots --json --tag homelab || fail "snapshots: $(short)"
read -r SID STIME PATHS < <($PY latest < "$OUT") || fail "kein Snapshot im Repo"
read -ra P <<< "$PATHS"
log "Snapshot $SID vom $STIME: ${P[*]}"
R restore "$SID" --target "$TMP" || fail "restore $SID: $(short)"
res=$($PY compare "$TMP" "${P[@]}"); rc=$?
log "Vergleich: $res"
read -r NST NF NSQL NCMP NSAME ERRS < <(python3 -c '
import json,sys; r=json.loads(sys.argv[1])
print(r["stands"], r["files"], r["sqlite"], r["compared"], r["same"], "; ".join(r["errors"])[:300] or "-")' "$res")
[ $rc -eq 0 ] || fail "Snapshot $SID: ${ERRS}"
MIN=$(( ( $(date +%s) - T0 + 59 ) / 60 ))
D8=$(date -d "${STIME/T/ }" +%d.%m. 2>/dev/null || echo "$STIME")
notify "🧪 Restore-Test B2 ok: Snapshot $SID vom $D8 · $NST Stände · $NF Dateien · SQLite $NSQL ok · $NSAME/$NCMP Stichproben gleich · $MIN Min"
log "ok"
exit 0
