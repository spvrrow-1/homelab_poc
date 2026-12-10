#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Nächtliches Backup auf pi-base (cron 03:30, flock). Kein sudo nötig, Container laufen weiter.
#  1) pi-base: Staging (bk.py stage pi-base, SQLite über Backup-API) -> Stand /srv/backup/pi-base/<Datum>/
#  2) pi-services: holt dessen Staging (dort 03:15 erzeugt) per rsync/SSH, nur lesend (rrsync -ro)
#     -> /srv/backup/pi-services/<Datum>/
#  Stände mit rsync --link-dest (unveränderte Dateien = Hardlinks), Prüfung (MANIFEST + integrity_check),
#  Rotation 14 täglich + 8 wöchentlich, Fehler sofort per Telegram (Admin-Bot, Thema System),
#  sonntags eine Kurzzeile. Status: <root>/.last.json (-> ops/sync/status-pi-base.sh).
# Ziel: PI_SERVICES_SSH aus ~/.config/homelab/homelab.env (z. B. pi@pi-services; MagicDNS-Name oder Tailscale-IP).
# Umgebung (nur für Tests): BACKUP_ROOT, BACKUP_NOTIFY=0, REMOTE_SRC (lokaler Ordner statt SSH), BACKUP_KEY
set -uo pipefail
D=$(cd "$(dirname "$0")" && pwd)
ROOT=${BACKUP_ROOT:-/srv/backup}
export BACKUP_ROOT=$ROOT
[ -f ~/.config/homelab/homelab.env ] && . ~/.config/homelab/homelab.env
KEY=${BACKUP_KEY:-$HOME/.ssh/backup_pi_services}
TARGET=${PI_SERVICES_SSH:-pi@pi-services}
DATE=$(date +%F)
ERR=()
DONE=
BK="python3 $D/bk.py"
log() { echo "$(date '+%F %T') $*"; }
err() { ERR+=("$*"); log "FEHLER $*"; }

finish() {
  DONE=1
  local ok=1 size; [ ${#ERR[@]} -eq 0 ] || ok=0
  size=$(du -sh "$ROOT" 2>/dev/null | cut -f1)
  [ -w "$ROOT" ] && $BK record "$ok" "${size:-?}" "${ERR[@]}"
  local msg=""
  if [ $ok = 0 ]; then
    msg="⚠️ Backup FEHLER $DATE:"; for e in "${ERR[@]}"; do msg+=$'\n'"• $e"; done
  elif [ "$(date +%u)" = 7 ]; then
    msg=$($BK summary)
  fi
  if [ -n "$msg" ]; then
    if [ "${BACKUP_NOTIFY:-1}" = 1 ]; then $BK notify "$msg"; else log "(Telegram aus) $msg"; fi
  fi
  log "Ende: $([ $ok = 1 ] && echo OK || echo "FEHLER (${#ERR[@]})"), $ROOT ${size:-?}"
  exit $((1 - ok))
}
trap '[ -n "$DONE" ] || { err "unerwarteter Abbruch"; finish; }' EXIT

# snap <host> <rsync-quelle> [rsync-optionen...]  -> Stand <root>/<host>/<Datum>; SNAP_MSG bei Fehler
snap() {
  local host=$1 src=$2; shift 2
  local hd=$ROOT/$host prev tmp la=() grow="–"
  mkdir -p "$hd" && chmod 700 "$hd"
  prev=$(ls -1d "$hd"/[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] 2>/dev/null | sort | tail -1)
  tmp=$hd/.incomplete-$DATE
  rm -rf "$tmp"
  [ -n "$prev" ] && la=(--link-dest="$prev")
  if ! rsync -a --stats "${la[@]}" "$@" "$src" "$tmp/" > "$hd/.rsync.log" 2>&1; then
    SNAP_MSG="rsync: $( (grep -iE 'ssh:|rsync:|rrsync|denied|refused|timed out|no route|error' "$hd/.rsync.log" || tail -2 "$hd/.rsync.log") | head -2 | tr '\n' ' ' | cut -c1-250)"
    rm -rf "$tmp"
    return 1
  fi
  chmod 700 "$tmp"
  [ -n "$prev" ] && grow="$(du -sk "$prev" "$tmp" | tail -1 | cut -f1) KB ggü. $(basename "$prev")"
  local v; v=$($BK verify "$tmp" 2>&1) || err "$host: $v"
  if [ -d "$hd/$DATE" ]; then mv "$hd/$DATE" "$hd/.replaced-$DATE"; fi
  mv "$tmp" "$hd/$DATE"
  rm -rf "$hd/.replaced-$DATE"
  log "$host: Stand $DATE $(du -sh "$hd/$DATE" | cut -f1), Zuwachs $grow, $(grep -m1 'files transferred' "$hd/.rsync.log" | sed 's/Number of regular //') · $v"
  return 0
}

log "Start Backup -> $ROOT"
if [ ! -d "$ROOT" ] || [ ! -w "$ROOT" ]; then
  err "$ROOT nicht beschreibbar (einmal: sudo bash ~/homelab/ops/tools/backup-perms.sh)"
  finish
fi
mkdir -p "$ROOT/.staging" && chmod 700 "$ROOT/.staging"

# 1) pi-base selbst
out=$($BK stage pi-base "$ROOT/.staging/pi-base" 2>&1); rc=$?
log "$out"
[ $rc -eq 0 ] || err "pi-base-Staging: $(echo "$out" | grep FEHLER | head -3 | tr '\n' ' ')"
snap pi-base "$ROOT/.staging/pi-base/" || err "pi-base: $SNAP_MSG"

# 2) pi-services holen (über Tailscale)
if [ -n "${REMOTE_SRC:-}" ]; then
  snap pi-services "$REMOTE_SRC" || err "pi-services: $SNAP_MSG"
elif [ ! -f "$KEY" ]; then
  err "pi-services: Schlüssel $KEY fehlt"
elif snap pi-services "$TARGET:./" -e "ssh -i $KEY -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new"; then
  log "pi-services geholt"
else
  err "pi-services nicht geholt ($SNAP_MSG)"
fi
if [ -d "$ROOT/pi-services/$DATE" ]; then
  f=$($BK fresh "$ROOT/pi-services/$DATE" 6) || err "pi-services: $f"
fi

# 3) Rotation (nur Datumsordner in <root>/<host>)
for h in pi-base pi-services; do
  [ -d "$ROOT/$h" ] && log "Rotation $h: $($BK rotate "$ROOT/$h" 2>&1)"
done
finish
