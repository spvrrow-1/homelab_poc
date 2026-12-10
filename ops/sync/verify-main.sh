#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Prüft, ob ein Commit mit einem gepinnten OpenPGP-Schlüssel signiert ist (Aufruf aus homelab-sync.sh vor dem Reset).
#   verify-main.sh <commit>      (im Repo-Ordner aufrufen)
# Exit 0 = gültige Signatur eines gepinnten Schlüssels
#      1 = eindeutig NICHT gültig signiert (unsigniert, fremder Schlüssel, ungültig)
#      2 = Prüfung selbst ging nicht (gpg fehlt, Schlüssel nicht importierbar, ...) -> Aufrufer macht weiter
# Ausgabe: eine Zeile mit dem Grund. Keine Secrets.
# Standard-Pin: GitHubs Web-Flow-Schlüssel (signiert Merges/Squash-Merges über die Weboberfläche bzw. API).
# Eigene Schlüssel: VERIFY_PINS="<Fingerprint> ..." in ~/.config/homelab/homelab.env und den öffentlichen Schlüssel
# in den Schlüsselbund ~/.homelab-state/gnupg importieren. Material für den Standard-Pin: https://github.com/web-flow.gpg,
# sonst ops/sync/github-web-flow.asc (Kopie im Repo).
set -uo pipefail
C="${1:-}"
[ -n "$C" ] || { echo "kein Commit angegeben"; exit 2; }
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${HOMELAB_STATE:-$HOME/.homelab-state}"
export GNUPGHOME="${HOMELAB_GNUPGHOME:-$STATE/gnupg}"
# GitHub web-flow (seit 16.01.2024). Der alte Schlüssel 4AEE18F83AFDEB23 wurde zurückgezogen und gilt bewusst nicht.
PINS="${HOMELAB_VERIFY_PINS:-${VERIFY_PINS:-968479A1AFF927E37D1A566BB5690EEEBB952194}}"
KEYURL="${HOMELAB_WEBFLOW_URL-https://github.com/web-flow.gpg}"
for f in $PINS; do
  [[ "$f" =~ ^[0-9A-F]{40}$ ]] || { echo "Pin ist kein voller Fingerprint (40 Hex-Zeichen, groß): ${f:0:48}"; exit 2; }
done

command -v gpg >/dev/null 2>&1 || { echo "gpg fehlt"; exit 2; }
mkdir -p "$GNUPGHOME" 2>/dev/null && chmod 700 "$GNUPGHOME" 2>/dev/null || { echo "Schlüsselbund nicht anlegbar"; exit 2; }

have_pin() { local f; for f in $PINS; do gpg --batch --list-keys "$f" >/dev/null 2>&1 && return 0; done; return 1; }
if ! have_pin; then
  t=$(mktemp) || { echo "mktemp fehlgeschlagen"; exit 2; }
  if [ -n "$KEYURL" ] && curl -fsS -m 20 -o "$t" "$KEYURL" 2>/dev/null; then gpg --batch --quiet --import "$t" >/dev/null 2>&1; fi
  rm -f "$t"
  have_pin || gpg --batch --quiet --import "$DIR/github-web-flow.asc" >/dev/null 2>&1
  have_pin || { echo "gepinnter Schlüssel nicht importierbar"; exit 2; }
fi

raw=$(git cat-file commit "$C" 2>/dev/null) || { echo "Commit $C unbekannt"; exit 2; }
sig=$(printf '%s\n' "$raw" | sed -n '/^$/q; /^gpgsig /p')
[ -n "$sig" ] || { echo "unsigniert"; exit 1; }
case "$sig" in *"BEGIN PGP SIGNATURE"*) ;; *) echo "keine OpenPGP-Signatur"; exit 1;; esac

st=$(git -c gpg.program=gpg -c gpg.format=openpgp verify-commit --raw "$C" 2>&1 >/dev/null)
if ! printf '%s\n' "$st" | grep -q '^\[GNUPG:\] '; then echo "gpg ohne Statusausgabe"; exit 2; fi
if printf '%s\n' "$st" | grep -q '^\[GNUPG:\] GOODSIG '; then
  prim=$(printf '%s\n' "$st" | awk '$2=="VALIDSIG"{print $NF; exit}')
  for f in $PINS; do [ "$prim" = "$f" ] && { echo "ok (Schlüssel ${f: -16})"; exit 0; }; done
  echo "gültige Signatur, aber fremder Schlüssel ${prim: -16}"; exit 1
fi
for s in BADSIG EXPKEYSIG REVKEYSIG EXPSIG; do
  printf '%s\n' "$st" | grep -q "^\[GNUPG:\] $s " && { echo "Signatur ungültig ($s)"; exit 1; }
done
if printf '%s\n' "$st" | grep -q '^\[GNUPG:\] NO_PUBKEY '; then echo "fremder Schlüssel (unbekannt)"; exit 1; fi
echo "Prüfung unklar"; exit 2
