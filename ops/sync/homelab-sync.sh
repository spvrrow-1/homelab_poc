#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Läuft alle 5 Min per cron auf jedem Pi.
# 1) holt das Repo (main, URL aus ~/.config/homelab/homelab.env), 2) spielt Änderungen für diesen Host ein,
# 3) führt neue Einmal-Jobs aus jobs/<host>/ aus, 4) schreibt Status auf Branch status-<host>.
# Secrets (.env, Logins) liegen nur lokal und nie im Repo.
set -uo pipefail
HOST=${HOMELAB_HOST:-$(hostname)}   # HOMELAB_HOST: nur für lokale Tests
REPO=~/homelab
STATE=~/.homelab-state
LOG=$STATE/sync.log
mkdir -p "$STATE"
exec 9>"$STATE/lock"; flock -n 9 || exit 0
export GIT_SSH_COMMAND="ssh -i ~/.ssh/homelab_deploy -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new"
[ -f ~/.config/homelab/homelab.env ] && . ~/.config/homelab/homelab.env
URL=${HOMELAB_REPO_URL:?HOMELAB_REPO_URL fehlt in ~/.config/homelab/homelab.env}
export VERIFY_PINS=${VERIFY_PINS:-}   # optional: eigene Fingerprints statt GitHubs Web-Flow-Key (verify-main.sh)
ts() { date '+%Y-%m-%d %H:%M:%S'; }

# Signaturprüfung des neuen main-Commits (ops/sync/verify-main.sh, gepinnter Schlüssel).
# Modus in $STATE/verify-mode: warn (Standard) | enforce. warn: nur Log + einmal je Commit Telegram.
# enforce: nur bei EINDEUTIG ungültiger Signatur (Exit 1) nicht einspielen, auch keine Einmal-Jobs.
# Jeder Fehler der Prüfung selbst (Skript fehlt, gpg fehlt, Timeout, ...) -> weiter wie bisher + Warnung.
# Rückgabe 1 = blockieren.
verify_gate() {
  local c=$1 mode res rc short key msg
  mode=$(tr -dc 'a-z' < "$STATE/verify-mode" 2>/dev/null); [ "$mode" = enforce ] || mode=warn
  [ -f "$REPO/ops/sync/verify-main.sh" ] || return 0
  res=$(timeout 120 bash "$REPO/ops/sync/verify-main.sh" "$c" 2>&1 9>&-); rc=$?
  res=$(printf '%s' "$res" | tail -1 | tr -d '\000-\037' | cut -c1-120)
  if [ $rc -eq 0 ]; then echo "$(ts) signatur $c: $res" >> "$LOG"; return 0; fi
  short=${c:0:7}
  if [ $rc -eq 1 ]; then
    echo "$(ts) SIGNATUR $c: $res (Modus $mode)" >> "$LOG"
  else
    echo "$(ts) signatur-pruefung $c nicht moeglich (rc $rc): $res" >> "$LOG"
  fi
  key=$c; [ $rc -eq 1 ] || key="fehler: $res"   # Prüf-Fehler nur einmal je Grund melden, nicht je Commit
  if [ "$(cat "$STATE/verify-warned" 2>/dev/null)" != "$key" ]; then
    echo "$key" > "$STATE/verify-warned"
    if [ $rc -eq 1 ] && [ "$mode" = enforce ]; then
      msg="⛔ $HOST: main $short nicht signiert ($res), nicht eingespielt"
    elif [ $rc -eq 1 ]; then
      msg="⚠️ $HOST: main $short nicht signiert ($res), trotzdem eingespielt (Modus warn)"
    else
      msg="⚠️ $HOST: Signaturprüfung für main $short ging nicht ($res), eingespielt"
    fi
    timeout 30 bash "$REPO/ops/tools/notify.sh" "$msg" >/dev/null 2>&1 9>&- || true
  fi
  [ $rc -eq 1 ] && [ "$mode" = enforce ] && return 1
  return 0
}

[ -d "$REPO/.git" ] || git clone -q "$URL" "$REPO"
cd "$REPO" || exit 1
git fetch -q origin main || { echo "$(ts) fetch failed" >> "$LOG"; exit 1; }
OLD=$(cat "$STATE/applied" 2>/dev/null || echo none)
NEW=$(git rev-parse origin/main)
CHANGED=0
BLOCKED=0
if [ "$OLD" != "$NEW" ] && ! verify_gate "$NEW"; then
  BLOCKED=1   # enforce + ungültige Signatur: alter Stand bleibt, keine Jobs; Status wird weiter gemeldet
elif [ "$OLD" != "$NEW" ]; then
  git reset -q --hard origin/main
  echo "$(ts) apply $OLD -> $NEW" >> "$LOG"
  rc=0
  if [ -x "$REPO/ops/sync/apply-$HOST.sh" ]; then
    "$REPO/ops/sync/apply-$HOST.sh" "$OLD" "$NEW" > "$STATE/apply.log" 2>&1 9>&-; rc=$?
    echo "exit $rc" >> "$STATE/apply.log"
  fi
  # nur bei Erfolg als eingespielt merken -> sonst nächster Lauf versucht es erneut
  [ $rc -eq 0 ] && echo "$NEW" > "$STATE/applied"
  CHANGED=1
fi

# Einmal-Jobs: jobs/<host>/*.sh, jeder läuft genau einmal
mkdir -p "$STATE/jobs-done"
for j in "$REPO/jobs/$HOST/"*.sh; do
  [ $BLOCKED -eq 0 ] || break
  [ -e "$j" ] || continue
  n=$(basename "$j")
  [ -e "$STATE/jobs-done/$n" ] && continue
  { echo "== $n $(ts)"; timeout 1800 bash "$j" 9>&-; echo "exit $?"; } > "$STATE/jobs-done/$n" 2>&1
  CHANGED=1
done

# Status höchstens stündlich, sofort nach Änderungen
LAST=$(cat "$STATE/last-status" 2>/dev/null || echo 0)
NOW=$(date +%s)
if [ $CHANGED -eq 1 ] || [ $((NOW-LAST)) -ge 3600 ]; then
  S=$STATE/status; rm -rf "$S"; mkdir -p "$S"
  {
    echo "# $HOST  $(ts)"
    echo "applied: $(cat $STATE/applied 2>/dev/null)"
    echo; echo "## System"; uptime; vcgencmd measure_temp 2>/dev/null; vcgencmd get_throttled 2>/dev/null
    df -h / | tail -1; free -m | sed -n 2p
    echo; echo "## Docker"; docker ps --format '{{.Names}}  {{.Status}}' 2>&1
    [ -x "$REPO/ops/sync/status-$HOST.sh" ] && { echo; "$REPO/ops/sync/status-$HOST.sh" 2>&1 | tail -40; }
    echo; echo "## Letzter Apply"; tail -40 "$STATE/apply.log" 2>/dev/null
    echo; echo "## Sync-Log"; tail -15 "$LOG"
  } > "$S/STATUS.md"
  cp -r "$STATE/jobs-done" "$S/jobs" 2>/dev/null
  cd "$S" && git init -q -b "status-$HOST" && git add -A \
    && git -c user.name="$HOST" -c user.email="$HOST@homelab" commit -qm "status $(ts)" \
    && git push -qf "$URL" "status-$HOST" 2>>"$LOG" && echo "$NOW" > "$STATE/last-status"
fi
