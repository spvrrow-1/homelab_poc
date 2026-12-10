#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Secret auf diesem Pi speichern, ohne dass es im Repo/Chat landet. Werte werden geprüft, bevor sie gespeichert werden.
#   bash ~/homelab/ops/tools/setsecret.sh ai        -> ANTHROPIC_API_KEY in ~/.config/homelab/ai.env (Radar + Wochenbericht)
#   bash ~/homelab/ops/tools/setsecret.sh bot <name> -> TOKEN in ~/.config/homelab/bot-<name>.env (admin, security)
#   bash ~/homelab/ops/tools/setsecret.sh tailscale -> OAuth-Client (nur lesend) für Sentinel in ~/.config/homelab/tailscale.env
#   bash ~/homelab/ops/tools/setsecret.sh adguard  -> AdGuard-Login für Sentinel in ~/.config/homelab/adguard.env
#   bash ~/homelab/ops/tools/setsecret.sh b2|restic|hc -> Offsite-Backup und Totmannschalter (ops/tools/setsecret-offsite.sh)
set -uo pipefail
cq() { printf %s "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }   # Wert für curl -K "..." escapen
if [ "${1:-}" = tailscale ]; then
  # Sentinel: OAuth-Client NUR mit Lese-Rechten (Admin-Konsole → Settings → Trust credentials → Credential → OAuth),
  # Klickanleitung: security/sentinel/README.md. Scopes: devices:core:read, users:read, policy_file:read (verlangt zusätzlich
  # devices:core:read + devices:posture_attributes:read), feature_settings:read, logs:configuration:read – oder all:read.
  E=~/.config/homelab/tailscale.env
  read -rp "Client-ID: " ID; ID="$(echo -n "$ID" | tr -d '[:space:]')"
  read -rsp "Client-Secret (wird nicht angezeigt), dann Enter: " V; echo
  V="$(echo -n "$V" | tr -d '[:space:]')"
  [ -n "$ID" ] && [ -n "$V" ] || { echo "❌ Leer. Nichts geändert."; exit 1; }
  R=$(printf 'url = "https://api.tailscale.com/api/v2/oauth/token"\ndata-urlencode = "client_id=%s"\ndata-urlencode = "client_secret=%s"\ndata = "grant_type=client_credentials"\n' "$(cq "$ID")" "$(cq "$V")" | curl -s -m 20 -K -)
  T=$(echo "$R" | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')
  [ -n "$T" ] || { echo "❌ Client-ID/Secret abgelehnt. Nichts geändert."; exit 1; }
  SC=$(echo "$R" | sed -n 's/.*"scope":"\([^"]*\)".*/\1/p')
  if [ -n "$SC" ]; then
    for s in $SC; do case "$s" in *:read) ;; *) echo "❌ Client hat Schreibrecht ($s). Bitte neuen Client nur mit Read anlegen. Nichts geändert."; exit 1;; esac; done
    echo "  ✅ nur Lese-Scopes: $SC"
  else
    echo "  ℹ️ Scopes nicht in der Antwort – bitte sicher sein, dass beim Anlegen nur „Read“ gewählt war."
  fi
  ok=1
  for p in "devices Geräte" "users Nutzer" "acl ACL" "settings Einstellungen" "logging/configuration?start=$(date -u -d '-5 min' +%FT%TZ)&end=$(date -u +%FT%TZ) Audit-Log"; do
    path=${p% *}; name=${p##* }
    c=$(printf 'header = "Authorization: Bearer %s"\n' "$T" | curl -s -o /dev/null -w "%{http_code}" -m 20 -K - "https://api.tailscale.com/api/v2/tailnet/-/$path")
    if [ "$c" = 200 ]; then echo "  ✅ $name lesbar"; else echo "  ⚠️ $name: HTTP $c (Scope fehlt?)"; [ "$name" = Geräte ] && ok=0; fi
  done
  [ $ok -eq 1 ] || { echo "❌ Ohne devices:core:read geht es nicht. Nichts geändert."; exit 1; }
  mkdir -p ~/.config/homelab && chmod 700 ~/.config/homelab
  ( umask 077; printf 'TS_CLIENT_ID=%s\nTS_CLIENT_SECRET=%s\n' "$ID" "$V" > "$E.tmp" ); mv "$E.tmp" "$E"; chmod 600 "$E"
  rm -f ~/sentinel-data/ts_token.json
  python3 ~/homelab/security/sentinel/sentinel.py accept "$E" >/dev/null 2>&1 || true   # eigene Änderung, kein ⚠️
  echo "✅ geprüft und gespeichert in $E"
  echo "Nächster Schritt: nichts – der Wächter liest ab dem nächsten Lauf (≤ 5 Min); erste Runde = Basis, kein Alarm."
  echo "Kontrolle: python3 ~/homelab/security/sentinel/sentinel.py status"
  exit 0
fi
if [ "${1:-}" = adguard ]; then
  # Sentinel: AdGuard-Zugang (nur lesend genutzt: Query-Log, Filterlisten). AdGuard kennt keine Nur-Lese-Nutzer.
  E=~/.config/homelab/adguard.env
  [ -f ~/.config/homelab/homelab.env ] && . ~/.config/homelab/homelab.env
  DU="http://${PI_BASE_TS_IP:-127.0.0.1}"
  read -rp "AdGuard-URL [$DU]: " U; U="$(echo -n "${U:-$DU}" | tr -d '[:space:]')"
  read -rp "Benutzer [admin]: " N; N="$(echo -n "${N:-admin}" | tr -d '[:space:]')"
  read -rsp "Passwort (wird nicht angezeigt), dann Enter: " V; echo
  [ -n "$V" ] || { echo "❌ Leer. Nichts geändert."; exit 1; }
  c=$(printf 'user = "%s:%s"\n' "$(cq "$N")" "$(cq "$V")" | curl -s -o /dev/null -w "%{http_code}" -m 15 -K - "$U/control/status")
  [ "$c" = 200 ] || { echo "❌ AdGuard lehnt ab (HTTP $c). Nichts geändert."; exit 1; }
  mkdir -p ~/.config/homelab && chmod 700 ~/.config/homelab
  ( umask 077; printf 'ADGUARD_URL=%s\nADGUARD_USER=%s\nADGUARD_PASS=%s\n' "$U" "$N" "$V" > "$E.tmp" ); mv "$E.tmp" "$E"; chmod 600 "$E"
  python3 ~/homelab/security/sentinel/sentinel.py accept "$E" >/dev/null 2>&1 || true   # eigene Änderung, kein ⚠️
  echo "✅ geprüft und gespeichert in $E"
  echo "Nächster Schritt: in AdGuard (Filter → DNS-Blocklisten → Hinzufügen → aus Liste) eine Sicherheitsliste aktivieren,"
  echo "  z. B. „HaGeZi's Threat Intelligence Feeds“ – sonst meldet Sentinel nur Safe-Browsing-Treffer."
  echo "Kontrolle: python3 ~/homelab/security/sentinel/sentinel.py status"
  exit 0
fi
# Offsite-Backup (B2, restic) und Totmannschalter (healthchecks.io): eigene Datei, gleiche Regeln
case "${1:-}" in b2|restic|hc|hc-*) exec bash "$(dirname "$0")/setsecret-offsite.sh" "$@";; esac
case "${1:-}" in
  ai)  F=ai.env; K=ANTHROPIC_API_KEY; P="Anthropic-API-Key einfügen";;
  bot) [[ "${2:-}" =~ ^[a-z0-9]+$ ]] || { echo "Aufruf: setsecret.sh bot <name>  (admin|security)"; exit 1; }
       F=bot-$2.env; K=TOKEN; P="Token für Bot '$2' (von BotFather) einfügen";;
  *) echo "Aufruf: setsecret.sh ai|bot <name>|tailscale|adguard|b2|restic|hc"; exit 1;;
esac
read -rsp "$P (wird nicht angezeigt), dann Enter: " V; echo
V="$(echo -n "$V" | tr -d '[:space:]')"
if [ "$1" = bot ]; then
  R=$(curl -s -m 20 "https://api.telegram.org/bot$V/getMe")
  echo "$R" | grep -q '"ok":true' || { echo "❌ Token abgelehnt. Nichts geändert."; exit 1; }
  echo "Bot: @$(echo "$R" | sed -n 's/.*"username":"\([^"]*\)".*/\1/p')"
else
  case "$V" in sk-ant-*) ;; *) echo "❌ Sieht nicht wie ein Anthropic-Key aus. Nichts geändert."; exit 1;; esac
  c=$(curl -s -o /dev/null -w "%{http_code}" https://api.anthropic.com/v1/models -H "x-api-key: $V" -H "anthropic-version: 2023-06-01")
  [ "$c" = 200 ] || { echo "❌ Key abgelehnt (HTTP $c). Nichts geändert."; exit 1; }
fi
mkdir -p ~/.config/homelab && chmod 700 ~/.config/homelab
touch ~/.config/homelab/$F && chmod 600 ~/.config/homelab/$F
grep -v "^$K=" ~/.config/homelab/$F > ~/.config/homelab/$F.tmp; echo "$K=$V" >> ~/.config/homelab/$F.tmp
mv ~/.config/homelab/$F.tmp ~/.config/homelab/$F; chmod 600 ~/.config/homelab/$F
echo "✅ geprüft und gespeichert in ~/.config/homelab/$F"
if [ "$1" = bot ]; then
  CID=$(sed -n 's/^TELEGRAM_CHAT_ID=//p' ~/.config/homelab/telegram.env | tr -d '"')
  if curl -s -m 20 "https://api.telegram.org/bot$V/sendMessage" --data-urlencode "chat_id=$CID" --data-urlencode "text=✅ Bot '$2' ist mit $(hostname) verbunden." | grep -q '"ok":true'; then
    echo "📨 Testnachricht gesendet – schau in Telegram."
  else
    echo "⚠️ Testnachricht ging nicht raus. Hast du im Bot schon /start gedrückt?"
  fi
fi
