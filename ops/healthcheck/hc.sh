#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Externer Totmannschalter (healthchecks.io), cron alle 5 Min auf jedem Pi.
# Pingt die Check-URL nur, wenn die Kernchecks ok sind:
#   sync     homelab-sync holt main (~/homelab/.git/FETCH_HEAD jünger als 15 Min)
#   docker   Docker-Daemon antwortet
#   disk     / unter 95 % voll
#   sentinel (nur pi-base) Sentinel-Wächter lief in den letzten 10 Min
# Bleibt der Ping aus (Pi aus, kein Netz, Checks rot), alarmiert healthchecks.io nach Ablauf von Period + Grace.
# Nach 3 roten Läufen in Folge (15 Min) zusätzlich einmal /fail mit dem Grund -> Alarm sofort.
# Ohne ~/.config/homelab/hc-<host>.env: tut nichts. Die Ping-URL ist ein Secret: nie ausgeben, nie loggen,
# nicht auf der Kommandozeile (curl liest sie über -K von stdin).
#   hc.sh          Lauf (cron)
#   hc.sh --dry    nur Checks anzeigen, nicht pingen
# Umgebung (Tests): HC_CONF, HC_HOST, HC_STATE, HC_REPO, SENTINEL_DATA, HC_CURL, HC_DOCKER, HC_DF_LIMIT
set -uo pipefail
DRY=0; [ "${1:-}" = --dry ] && DRY=1
HOST=${HC_HOST:-$(hostname)}
CONF=${HC_CONF:-$HOME/.config/homelab}
ST=${HC_STATE:-$HOME/.cache/homelab}
REPO=${HC_REPO:-$HOME/homelab}
SDATA=${SENTINEL_DATA:-$HOME/sentinel-data}
CURL=${HC_CURL:-curl}
DOCKER=${HC_DOCKER:-docker}
mkdir -p "$ST"
URL=$(sed -n 's/^HC_PING_URL=//p' "$CONF/hc-$HOST.env" 2>/dev/null | head -1)
if [ -z "$URL" ] && [ $DRY = 0 ]; then exit 0; fi

age_min() { local m; m=$(stat -c %Y "$1" 2>/dev/null) || { echo 99999; return; }; echo $(( ($(date +%s) - m) / 60 )); }
bad=()
a=$(age_min "$REPO/.git/FETCH_HEAD"); [ "$a" -le 15 ] || bad+=("sync: letzter Abruf vor $a Min")
timeout 20 "$DOCKER" info >/dev/null 2>&1 || bad+=("docker antwortet nicht")
u=$(df -P / 2>/dev/null | awk 'NR==2{gsub("%","",$5); print $5}'); [ "${u:-100}" -lt "${HC_DF_LIMIT:-95}" ] || bad+=("disk: / ${u:-?} % voll")
if [ "$HOST" = pi-base ]; then
  lr=$(python3 - "$SDATA/sentinel.db" <<'PY' 2>/dev/null
import sqlite3, sys, time
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True, timeout=10)
r = c.execute("select v from kv where k='last_run'").fetchone()
print(int((time.time() - float(r[0])) // 60) if r else 99999)
PY
)
  [ "${lr:-99999}" -le 10 ] || bad+=("sentinel: letzter Lauf vor ${lr:-?} Min")
fi

if [ $DRY = 1 ]; then
  echo "hc: $([ -n "$URL" ] && echo "ok (Ping-URL hinterlegt)" || echo "fehlt -> bash ~/homelab/ops/tools/setsecret.sh hc")"
  if [ ${#bad[@]} -eq 0 ]; then echo "Kernchecks: ok"; else printf 'Kernchecks: ROT – %s\n' "${bad[@]}"; fi
  exit 0
fi

cq() { printf %s "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
ping_() {   # ping_ <suffix> <text>
  printf 'url = "%s%s"\ndata-binary = "%s"\n' "$(cq "${URL%/}")" "$1" "$(cq "$2")" \
    | "$CURL" -fsS -m 10 --retry 2 -o /dev/null -K - 2>/dev/null
}
F=$ST/hc.fails
n=$(cat "$F" 2>/dev/null || echo 0)
ts() { date '+%F %T'; }
if [ ${#bad[@]} -eq 0 ]; then
  if ping_ "" "$HOST ok"; then
    [ "$n" -gt 0 ] && echo "$(ts) wieder ok (nach $n roten Läufen)"
    echo 0 > "$F"; rm -f "$ST/hc.pingfail"
  elif [ ! -e "$ST/hc.pingfail" ]; then
    echo "$(ts) Ping nicht zustellbar (Netz?)"; touch "$ST/hc.pingfail"
  fi
else
  n=$((n + 1)); echo $n > "$F"
  why=$(printf '%s; ' "${bad[@]}")
  echo "$(ts) rot ($n): ${why%; }"
  [ $n -eq 3 ] && { ping_ /fail "$HOST: ${why%; }" || echo "$(ts) /fail nicht zustellbar"; }
fi
exit 0
