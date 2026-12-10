#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Secrets für Offsite-Backup und Totmannschalter – aufgerufen über tools/setsecret.sh:
#   bash ~/homelab/ops/tools/setsecret.sh b2       -> Schlüssel für B2 (nur für den Backup-Bucket) in ~/.config/homelab/b2.env
#   bash ~/homelab/ops/tools/setsecret.sh restic   -> restic-Repo-Passwort (eigenes oder zufällig) in ~/.config/homelab/restic.env
#   bash ~/homelab/ops/tools/setsecret.sh hc       -> healthchecks.io-Ping-URL dieses Pis in ~/.config/homelab/hc-<host>.env
#                                                 (hc-pi-base / hc-pi-services gehen auch, müssen zum Pi passen)
# Werte werden nie angezeigt (Ausnahme: das zufällige restic-Passwort einmal zum Aufschreiben) und nie geloggt.
set -uo pipefail
C=${SETSECRET_CONF:-$HOME/.config/homelab}
H=${SETSECRET_HOME:-$HOME/homelab}
HOST=$(hostname)
cq() { printf %s "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
save() {   # save <datei> <inhalt>
  mkdir -p "$C" && chmod 700 "$C"
  ( umask 077; printf '%s' "$2" > "$1.tmp" ); mv "$1.tmp" "$1"; chmod 600 "$1"
  python3 "$H/security/sentinel/sentinel.py" accept "$1" >/dev/null 2>&1 || true   # eigene Änderung, kein ⚠️
}
repo_next() {   # nach b2/restic: Repo anlegen, wenn alles da ist; sonst sagen, was fehlt
  local miss=()
  [ -s "$C/b2.env" ] || miss+=("bash ~/homelab/ops/tools/setsecret.sh b2")
  [ -s "$C/restic.env" ] || miss+=("bash ~/homelab/ops/tools/setsecret.sh restic")
  command -v restic >/dev/null || miss+=("sudo apt install -y restic")
  if [ ${#miss[@]} -gt 0 ]; then
    echo "Nächste Befehle:"; printf '  %s\n' "${miss[@]}"; return 0
  fi
  echo "… prüfe/lege restic-Repo in B2 an"
  if bash "$H/ops/backup/offsite.sh" --init; then
    echo "✅ Offsite-Backup bereit. Läuft automatisch sonntags 04:15 (Ergebnis in Telegram, Thema System)."
    echo "Nächste Befehle (optional, jetzt einmal von Hand laufen lassen, dauert einige Minuten):"
    echo "  bash ~/homelab/ops/backup/offsite.sh && tail -5 ~/backup-data/offsite.log"
    echo "  bash ~/homelab/ops/backup/offsite-restore-test.sh && tail -3 ~/backup-data/offsite.log"
  else
    echo "❌ Repo nicht erreichbar (siehe oben). Key/Bucket prüfen, dann erneut: bash ~/homelab/ops/tools/setsecret.sh b2"
    return 1
  fi
}

case "${1:-}" in
b2)
  [ "$HOST" = pi-base ] || echo "ℹ️ Offsite-Backup läuft nur auf pi-base – du bist auf $HOST."
  read -rp "B2 keyID: " ID; ID="$(echo -n "$ID" | tr -d '[:space:]')"
  read -rsp "B2 applicationKey (wird nicht angezeigt), dann Enter: " K; echo
  K="$(echo -n "$K" | tr -d '[:space:]')"
  [ -n "$ID" ] && [ -n "$K" ] || { echo "❌ Leer. Nichts geändert."; exit 1; }
  R=$(printf '%s\n%s\n' "$ID" "$K" | python3 "$H/ops/backup/offsite.py" b2check); rc=$?
  get() { python3 -c 'import json,sys;v=json.loads(sys.argv[1]).get(sys.argv[2]);print("" if v is None else v)' "$R" "$1" 2>/dev/null; }
  if [ $rc -ne 0 ]; then echo "❌ $(get error || echo "$R" | head -c 200). Nichts geändert."; exit 1; fi
  B=$(get bucket); EP=$(get endpoint)
  echo "  ✅ Key gilt nur für Bucket: $B"
  echo "  ✅ Rechte lesen/schreiben/löschen da · S3-Endpunkt: $EP"
  [ "$(get private)" = True ] && echo "  ✅ Bucket privat"
  [ "$(get lifecycle)" = True ] && echo "  ✅ Lifecycle: nur letzte Version"
  python3 -c 'import json,sys;[print("  ⚠️",w) for w in json.loads(sys.argv[1]).get("warnings",[])]' "$R"
  save "$C/b2.env" "$(printf 'B2_KEY_ID=%s\nB2_APP_KEY=%s\nB2_BUCKET=%s\nB2_S3_ENDPOINT=%s\n' "$ID" "$K" "$B" "$EP")"
  echo "✅ geprüft und gespeichert in $C/b2.env"
  repo_next; exit $?
  ;;
restic)
  E=$C/restic.env
  if [ -s "$E" ]; then
    echo "ℹ️ Repo-Passwort ist schon gesetzt. Ändern geht NICHT hier (das Repo bliebe mit dem alten verschlüsselt),"
    echo "   sondern nur mit: restic key passwd (danach restic.env von Hand anpassen)."
    read -rp "Zum Aufschreiben jetzt anzeigen? [j/N] " a
    [ "$a" = j ] && { echo; sed -n 's/^RESTIC_PASSWORD=//p' "$E"; echo; echo "Danach: clear"; }
    exit 0
  fi
  read -rsp "Repo-Passwort eingeben (mind. 16 Zeichen) – oder nur Enter für ein zufälliges: " P; echo
  gen=0
  if [ -z "$P" ]; then
    P=$(python3 -c 'import secrets;print(secrets.token_urlsafe(30))'); gen=1
  else
    read -rsp "Nochmal: " P2; echo
    [ "$P" = "$P2" ] || { echo "❌ Ungleich. Nichts geändert."; exit 1; }
    [ ${#P} -ge 16 ] || { echo "❌ Zu kurz (${#P} Zeichen, mind. 16). Nichts geändert."; exit 1; }
    case "$P" in *$'\n'*|*\ *) echo "❌ Bitte ohne Leerzeichen. Nichts geändert."; exit 1;; esac
  fi
  echo
  echo "‼️  OHNE DIESES PASSWORT SIND ALLE B2-BACKUPS WERTLOS – es gibt keine Wiederherstellung."
  echo "    Die Kopie auf pi-base reicht nicht: ist die SSD weg, ist auch das Passwort weg."
  echo "    → Zusätzlich offline aufbewahren: Passwortmanager UND Papier (z. B. bei den Unterlagen)."
  if [ $gen = 1 ]; then
    echo; echo "    Zufälliges Passwort (einmalig angezeigt):"; echo; echo "    $P"; echo
    read -rp "Zur Kontrolle die letzten 4 Zeichen eintippen: " L
    [ "$L" = "${P: -4}" ] || { echo "❌ Passt nicht. Nichts gespeichert – nochmal starten."; exit 1; }
  else
    read -rp "Offline notiert? [j/N] " a; [ "$a" = j ] || { echo "Nichts gespeichert."; exit 1; }
  fi
  save "$E" "$(printf 'RESTIC_PASSWORD=%s\n' "$P")"
  echo "✅ gespeichert in $E (Bildschirm jetzt leeren: clear)"
  repo_next; exit $?
  ;;
hc|hc-*)
  want=${1#hc}; want=${want#-}
  if [ -n "$want" ] && [ "$want" != "$HOST" ]; then
    echo "❌ $1 gehört auf den Pi „$want“, du bist auf „$HOST“. Dort ausführen: bash ~/homelab/ops/tools/setsecret.sh hc"; exit 1
  fi
  E=$C/hc-$HOST.env
  read -rsp "Ping-URL des Checks „$HOST“ (https://hc-ping.com/…, wird nicht angezeigt), dann Enter: " U; echo
  U="$(echo -n "$U" | tr -d '[:space:]')"; U=${U%/}
  if ! [[ "$U" =~ ^https://hc-ping\.com/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] \
     && ! [[ "$U" =~ ^https://hc-ping\.com/[A-Za-z0-9_-]{22}/[a-z0-9-]+$ ]]; then
    echo "❌ Sieht nicht wie eine Ping-URL aus (https://hc-ping.com/<uuid>). Nichts geändert."; exit 1
  fi
  body=$(printf 'url = "%s"\ndata-binary = "setsecret %s"\n' "$(cq "$U")" "$HOST" | curl -s -m 15 -K - 2>/dev/null)
  [ "$body" = OK ] || { echo "❌ healthchecks.io kennt die URL nicht (Antwort: ${body:0:40}). Nichts geändert."; exit 1; }
  save "$E" "$(printf 'HC_PING_URL=%s\n' "$U")"
  echo "✅ geprüft (Test-Ping angekommen, Check ist jetzt „up“) und gespeichert in $E"
  echo "Kernchecks jetzt: $(bash "$H/ops/healthcheck/hc.sh" --dry | tail -1)"
  echo "Nächster Schritt: nichts – ab jetzt pingt dieser Pi alle 5 Min. Kontrolle: healthchecks.io → Check „$HOST“."
  [ "$HOST" = pi-base ] && echo "Für pi-services dort: bash ~/homelab/ops/tools/setsecret.sh hc"
  exit 0
  ;;
*) echo "Aufruf: setsecret.sh b2|restic|hc"; exit 1;;
esac
