#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Whitelist-Ausführer für den Admin-Bot. Läuft lokal (pi-base) oder als SSH-Forced-Command (pi-services).
#   status | metrics (JSON für /live) | logs <dienst> | restart <dienst> | reboot | poweroff
#   secscan (Sicherheits-Rohdaten als JSON: System-Checks jetzt + letzter Trivy-Lauf; nur lesend)
#   sentinel (Sentinel-Alarme der letzten 7 Tage + Lebenszeichen als JSON; nur lesend)
#   sentinel ok <id> („✅ war ich“ für Sentinel-Alarm <id> dieses Hosts: Quelle 24 h still)
#   security-token (Security-Bot-Token + Thema-ID über stdin, für Sentinel-Alarme dieses Hosts)
#   admin-token (Token über stdin, nur für Systemmeldungen)
# Dienste: Docker-Container dieses Hosts + feste Bot-Liste. Alles andere: exit 2.
set -uo pipefail
if [ $# -eq 0 ] && [ -n "${SSH_ORIGINAL_COMMAND:-}" ]; then
  read -r -a ARGS <<< "$SSH_ORIGINAL_COMMAND"; set -- "${ARGS[@]}"
fi
CMD="${1:-}"; SVC="${2:-}"
BOTS="adminbot secbot"
deny() { echo "nicht erlaubt: $*"; exit 2; }
run() { if [ -n "${AGENT_DRY:-}" ]; then echo "DRY: $*"; else "$@"; fi; }
containers() { docker ps -a --format '{{.Names}}' 2>/dev/null; }
botlog() {
  case "$1" in
    adminbot) echo ~/admin-data/bot.log;; secbot) echo ~/security-data/bot.log;;
  esac
}
botpat() {   # pgrep/pkill-Muster je Bot (Python-Prozess aus dem Repo)
  case "$1" in
    adminbot) echo "python3 .*/ops/admin/adminbot.py";; secbot) echo "python3 .*/security/radar/bot.py";;
  esac
}
valid() {
  [[ "$1" =~ ^[A-Za-z0-9_.-]+$ ]] || return 1
  for b in $BOTS; do [ "$b" = "$1" ] && return 0; done
  containers | grep -qx -- "$1"
}
is_bot() { for b in $BOTS; do [ "$b" = "$1" ] && return 0; done; return 1; }
case "$CMD" in
  status)
    echo "host: $(hostname)"
    echo "temp: $(vcgencmd measure_temp 2>/dev/null | cut -d= -f2 || echo '?')"
    echo "last: $(cut -d' ' -f1-3 /proc/loadavg) · up $(uptime -p 2>/dev/null | sed 's/up //')"
    echo "ram: $(free -m | awk '/Mem:/{printf "%d/%d MB frei", $7, $2}')"
    echo "disk: $(df -h / | awk 'NR==2{print $4" frei ("$5" belegt)"}')"
    echo "docker: $(docker ps --format '{{.Names}} {{.Status}}' 2>/dev/null | sed 's/ (healthy)//' | tr '\n' ';' | sed 's/;$//; s/;/ · /g')"
    for b in $BOTS; do pgrep -f "$(botpat "$b")" >/dev/null && echo "bot: $b läuft"; done
    exit 0
    ;;
  metrics)
    # Nur lesend, eine Zeile JSON für /live: Temp, throttled, Last, CPU-Zähler, RAM, Platte, Uptime, Container, Bots
    [ $# -le 1 ] || deny "metrics ohne Argumente"
    num() { [[ "${1:-}" =~ ^[0-9]+(\.[0-9]+)?$ ]] && printf %s "$1" || printf null; }
    t=""; [ -r /sys/class/thermal/thermal_zone0/temp ] && t=$(awk '{printf "%.1f", $1/1000}' /sys/class/thermal/thermal_zone0/temp 2>/dev/null)
    [ -n "$t" ] || t=$(vcgencmd measure_temp 2>/dev/null | sed -n "s/^temp=\([0-9.]*\).*/\1/p")
    th=$(vcgencmd get_throttled 2>/dev/null | sed -n 's/^throttled=\(0x[0-9a-fA-F]\{1,8\}\)$/\1/p')
    read -r l1 l5 l15 _ < /proc/loadavg
    read -r cb ct <<< "$(awk '/^cpu /{b=$2+$3+$4+$7+$8+$9; print b, b+$5+$6}' /proc/stat)"
    read -r mu mt <<< "$(awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} END{printf "%d %d", (t-a)/1024, t/1024}' /proc/meminfo)"
    read -r du dt dp <<< "$(df -P -B1 / | awk 'NR==2{gsub("%","",$5); print $3, $2, $5}')"
    up=$(cut -d' ' -f1 /proc/uptime | cut -d. -f1)
    h=$(hostname); [[ "$h" =~ ^[A-Za-z0-9.-]+$ ]] || h="?"
    cs=$(docker ps -a --format '{{.Names}}|{{.State}}|{{.Status}}' 2>/dev/null | while IFS='|' read -r n st stat; do
           [[ "$n" =~ ^[A-Za-z0-9_.-]+$ ]] || continue
           case "$stat" in *"(unhealthy)"*) s=unhealthy;; *"health: starting"*) s=starting;; *"(healthy)"*) s=healthy;;
                           *) [[ "$st" =~ ^[a-z]+$ ]] && s=$st || s="?";; esac
           [ "$s" = running ] && s=up
           printf '{"n":"%s","s":"%s"},' "$n" "$s"
         done)
    bs=$(for b in $BOTS; do pgrep -f "$(botpat "$b")" >/dev/null && printf '"%s",' "$b"; done)
    printf '{"host":"%s","temp":%s,"throttled":%s,"load":[%s,%s,%s],"ncpu":%s,"cpu":[%s,%s],"ram":[%s,%s],"disk":[%s,%s,%s],"uptime":%s,"containers":[%s],"bots":[%s]}\n' \
      "$h" "$(num "$t")" "$([ -n "$th" ] && printf '"%s"' "$th" || printf null)" "$(num "$l1")" "$(num "$l5")" "$(num "$l15")" \
      "$(num "$(nproc 2>/dev/null)")" "$(num "$cb")" "$(num "$ct")" "$(num "$mu")" "$(num "$mt")" \
      "$(num "$du")" "$(num "$dt")" "$(num "$dp")" "$(num "$up")" "${cs%,}" "${bs%,}"
    exit 0
    ;;
  secscan)
    # Nur lesend, ohne Argumente: security/report/scan.py quick (Trivy läuft getrennt per cron, nie über SSH)
    [ $# -le 1 ] || deny "secscan ohne Argumente"
    S="$(cd "$(dirname "$0")/../.." && pwd)/security/report/scan.py"
    [ -f "$S" ] || { echo '{"error":"secreport fehlt"}'; exit 0; }
    if [ -n "${AGENT_DRY:-}" ]; then echo "DRY: python3 $S quick"; exit 0; fi
    timeout 90 nice -n 10 python3 "$S" quick
    ;;
  sentinel)
    # ohne Argumente (nur lesend): pi-base holt so die Alarme dieses Hosts (Wochenbericht) und prüft, ob der Wächter läuft
    # ok <id>: Knopf „✅ war ich“ an einem Alarm dieses Hosts (Security-Bot auf pi-base gibt den Klick weiter)
    S="$(cd "$(dirname "$0")/../.." && pwd)/security/sentinel/sentinel.py"
    if [ $# -le 1 ]; then A=(export)
    elif [ $# -eq 3 ] && [ "$SVC" = ok ] && [[ "${3:-}" =~ ^[0-9]{1,9}$ ]]; then A=(ok "$3")
    else deny "sentinel [ok <id>]"; fi
    [ -f "$S" ] || { echo '{"error":"sentinel fehlt"}'; exit 0; }
    if [ -n "${AGENT_DRY:-}" ]; then echo "DRY: python3 $S ${A[*]}"; exit 0; fi
    timeout 30 python3 "$S" "${A[@]}"
    ;;
  logs|restart)
    [ -n "$SVC" ] || deny "$CMD ohne Dienst"
    valid "$SVC" || deny "$SVC"
    if [ "$CMD" = logs ]; then
      if is_bot "$SVC"; then tail -30 "$(botlog "$SVC")" 2>&1; else docker logs --tail 30 "$SVC" 2>&1; fi
    else
      if is_bot "$SVC"; then run pkill -f "$(botpat "$SVC")"; echo "$SVC beendet, cron startet ihn binnen 1 Min neu"
      else run docker restart "$SVC"; fi
    fi
    ;;
  reboot|poweroff)
    echo "$(hostname): $CMD in 3 s"
    if [ -n "${AGENT_DRY:-}" ]; then echo "DRY: sudo -n /usr/sbin/$CMD"
    else ( sleep 3; sudo -n /usr/sbin/$CMD ) >/dev/null 2>&1 & fi
    ;;
  admin-token)
    # Admin-Bot-Token von pi-base übernehmen (für ops/tools/notify.sh). Wert kommt über stdin, wird nie ausgegeben.
    IFS= read -r T || true
    [[ "$T" =~ ^[0-9]{6,}:[A-Za-z0-9_-]{30,}$ ]] || deny "Token-Format"
    curl -s -m 15 "https://api.telegram.org/bot$T/getMe" | grep -q '"ok":true' || deny "Token abgelehnt"
    mkdir -p ~/.config/homelab && chmod 700 ~/.config/homelab
    ( umask 077; printf 'TOKEN=%s\n' "$T" > ~/.config/homelab/bot-admin.env )
    echo "admin-token gespeichert"
    bash ~/homelab/ops/tools/notify.sh "🧪 $(hostname) → Admin-Bot ok"
    ;;
  security-token)
    # Security-Bot-Token von pi-base (Sentinel-Alarme dieses Hosts ins Thema security, Knopf „war ich“ wirkt dann).
    # stdin: Zeile 1 Token, Zeile 2 Thema-ID (optional). Wert wird nie ausgegeben, keine Testnachricht.
    [ $# -le 1 ] || deny "security-token ohne Argumente"
    IFS= read -r T || true; IFS= read -r TID || true
    [[ "$T" =~ ^[0-9]{6,}:[A-Za-z0-9_-]{30,}$ ]] || deny "Token-Format"
    [ -z "$TID" ] || [[ "$TID" =~ ^[0-9]{1,9}$ ]] || deny "Thema-Format"
    if [ -n "${AGENT_DRY:-}" ]; then echo "DRY: security-token ok${TID:+ (Thema $TID)}"; exit 0; fi
    curl -s -m 15 "https://api.telegram.org/bot$T/getMe" | grep -q '"ok":true' || deny "Token abgelehnt"
    C=~/.config/homelab; mkdir -p $C && chmod 700 $C
    ( umask 077; printf 'TOKEN=%s\n' "$T" > $C/bot-security.env.tmp ) && mv $C/bot-security.env.tmp $C/bot-security.env
    G=$C/telegram-group.env
    if [ -n "$TID" ] && grep -q '^GROUP_ID=' "$G" 2>/dev/null; then
      { grep -v '^TOPIC_SECURITY=' "$G"; echo "TOPIC_SECURITY=$TID"; } > "$G.tmp" && chmod 600 "$G.tmp" && mv "$G.tmp" "$G"
    fi
    python3 ~/homelab/security/sentinel/sentinel.py accept $C/bot-security.env "$G" >/dev/null 2>&1 || true   # eigene Änderung
    echo "security-token gespeichert$([ -n "$TID" ] && grep -q '^TOPIC_SECURITY=' "$G" 2>/dev/null && echo ' + Thema')"
    ;;
  *) deny "${CMD:-leer}";;
esac
