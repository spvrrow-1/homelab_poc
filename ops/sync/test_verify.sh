#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Lokale Simulation der Signaturprüfung in homelab-sync.sh (ohne Pi, ohne Netz):
# Test-Repo mit signierten/unsignierten Commits, eigener Testschlüssel als Pin, Modus warn/enforce.
#   bash ops/sync/test_verify.sh      (braucht git und gpg)
set -uo pipefail
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
command -v gpg >/dev/null || { echo "SKIP: gpg fehlt"; exit 0; }
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1   # eigene Git-Konfiguration (gpg.format=ssh ...) nicht benutzen
T=$(mktemp -d)
cleanup() { for d in "$T/signer" "$T/other" "$T/home/.homelab-state/gnupg"; do gpgconf --homedir "$d" --kill all 2>/dev/null; done; rm -rf "$T"; }
trap cleanup EXIT
fail=0
ok()  { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }
mkkey() { mkdir -m 700 -p "$1"; GNUPGHOME="$1" gpg --batch -q --passphrase '' --quick-gen-key "$2 <test@example.invalid>" ed25519 sign never 2>/dev/null
          GNUPGHOME="$1" gpg --batch --with-colons -K 2>/dev/null | awk -F: '$1=="fpr"{print $10; exit}'; }
FPR=$(mkkey "$T/signer" "Test Pin"); OTHER=$(mkkey "$T/other" "Fremd")
[ -n "$FPR" ] && [ -n "$OTHER" ] || { echo "gpg-Testschlüssel fehlgeschlagen"; exit 1; }

git init -q --bare -b main "$T/remote.git"
D=$T/dev; git init -q -b main "$D"
mkdir -p "$D/ops/sync" "$D/ops/tools" "$D/jobs/testhost"
cp "$SRC/ops/sync/homelab-sync.sh" "$SRC/ops/sync/verify-main.sh" "$D/ops/sync/"
GNUPGHOME="$T/signer" gpg --batch --armor --export "$FPR" > "$D/ops/sync/github-web-flow.asc"   # Repo-Kopie = Testschlüssel
printf '#!/usr/bin/env bash\necho "$1" >> "$HOME/notify.log"\n' > "$D/ops/tools/notify.sh"
printf '#!/usr/bin/env bash\necho "apply $1 -> $2" >> "$HOME/apply.log"\n' > "$D/ops/sync/apply-testhost.sh"
chmod +x "$D/ops/sync/apply-testhost.sh"
commit() {  # commit <name> signer|other|none
  echo "echo lauf-$1" > "$D/jobs/testhost/$1.sh"; git -C "$D" add -A
  local g=(-c user.name=t -c user.email=t@example.invalid -c gpg.program=gpg -c gpg.format=openpgp -c commit.gpgsign=false)
  case "$2" in
    signer) GNUPGHOME="$T/signer" git -C "$D" "${g[@]}" -c user.signingkey="$FPR" commit -q -S -m "$1" ;;
    other)  GNUPGHOME="$T/other"  git -C "$D" "${g[@]}" -c user.signingkey="$OTHER" commit -q -S -m "$1" ;;
    none)   git -C "$D" "${g[@]}" commit -q -m "$1" ;;
  esac
  git -C "$D" push -q -f "$T/remote.git" main
  git -C "$D" rev-parse HEAD
}
export HOME=$T/home; mkdir -p "$HOME/.config/homelab"
echo "HOMELAB_REPO_URL=$T/remote.git" > "$HOME/.config/homelab/homelab.env"
S=$HOME/.homelab-state
run() { env HOMELAB_HOST=testhost HOMELAB_VERIFY_PINS="$FPR" HOMELAB_WEBFLOW_URL="" \
            ${NOPATH:+PATH="$NOPATH"} bash "$SRC/ops/sync/homelab-sync.sh" >/dev/null 2>&1; }
applied() { cat "$S/applied" 2>/dev/null; }
notes() { [ -f "$HOME/notify.log" ] && wc -l < "$HOME/notify.log" || echo 0; }
done_job() { [ -e "$S/jobs-done/$1.sh" ]; }

# 1) signiert -> eingespielt, apply-<host>.sh lief, keine Warnung (Schlüssel aus Repo-Kopie, da URL leer)
c1=$(commit j1 signer); run
[ "$(applied)" = "$c1" ] && done_job j1 && [ "$(notes)" = 0 ] && ok "signiert: eingespielt, keine Warnung" || bad "signiert"
grep -q "apply none -> $c1" "$HOME/apply.log" 2>/dev/null && ok "apply-<host>.sh unter ops/sync aufgerufen" || bad "apply-Skript nicht gelaufen"
grep -q "signatur $c1: ok" "$S/sync.log" && ok "Log: signatur ok" || bad "Log signatur ok"

# 2) unsigniert, warn (Standard) -> eingespielt + genau 1 Warnung, auch nach weiterem Lauf
c2=$(commit j2 none); run; run
[ "$(applied)" = "$c2" ] && done_job j2 && [ "$(notes)" = 1 ] && ok "unsigniert/warn: eingespielt, 1 Warnung" || bad "unsigniert/warn ($(notes))"
grep -q "trotzdem eingespielt" "$HOME/notify.log" && ok "Warntext warn" || bad "Warntext warn"

# 3) unsigniert, enforce -> nicht eingespielt, kein Job, 1 Warnung, bleibt bei Wiederholung blockiert
echo enforce > "$S/verify-mode"
c3=$(commit j3 none); run; run
[ "$(applied)" = "$c2" ] && [ "$(git -C "$HOME/homelab" rev-parse HEAD)" = "$c2" ] && ! done_job j3 && [ "$(notes)" = 2 ] \
  && ok "unsigniert/enforce: blockiert, kein Job, 1 Warnung" || bad "unsigniert/enforce"
grep -q "nicht eingespielt" "$HOME/notify.log" && ok "Warntext enforce" || bad "Warntext enforce"
[ -d "$S/status" ] && ok "Status läuft weiter" || bad "Status"

# 4) zurück auf warn -> wird eingespielt
echo warn > "$S/verify-mode"; run
[ "$(applied)" = "$c3" ] && done_job j3 && ok "warn danach: eingespielt" || bad "warn danach"

# 5) fremder Schlüssel, enforce -> blockiert
echo enforce > "$S/verify-mode"
c5=$(commit j5 other); run
[ "$(applied)" = "$c3" ] && ! done_job j5 && grep -q "fremder Schlüssel" "$S/sync.log" && ok "fremder Schlüssel/enforce: blockiert" || bad "fremder Schlüssel"

# 6) wieder signiert, enforce -> eingespielt (überholt den blockierten Commit)
c6=$(commit j6 signer); run
[ "$(applied)" = "$c6" ] && done_job j6 && done_job j5 && ok "signiert/enforce: eingespielt" || bad "signiert/enforce"

# 7) gpg fehlt, enforce, unsigniert -> Prüfung nicht möglich -> trotzdem eingespielt + Warnung (einmal je Grund)
NB=$T/nogpg; mkdir -p "$NB"; for b in git bash sed awk grep cat tail head cut tr date mkdir flock timeout rm cp mktemp \
  chmod basename dirname env wc ssh hostname uptime df free sleep printf; do p=$(command -v $b) && ln -sf "$p" "$NB/$b"; done
n0=$(notes); c7=$(commit j7 none); NOPATH=$NB run
c8=$(commit j8 none); NOPATH=$NB run
[ "$(applied)" = "$c8" ] && done_job j8 && [ "$(notes)" = $((n0+1)) ] && grep -q "gpg fehlt" "$S/sync.log" \
  && ok "gpg fehlt/enforce: weiter + 1 Warnung" || bad "gpg fehlt ($(notes) vs $n0)"

# 8) Prüfskript kaputt (Syntaxfehler) -> weiter wie bisher
printf 'if then\n' > "$D/ops/sync/verify-main.sh"; c9=$(commit j9 signer); run
c10=$(commit j10 none); run
[ "$(applied)" = "$c10" ] && done_job j10 && ok "kaputtes Prüfskript: weiter" || bad "kaputtes Prüfskript"

# 9) Prüfskript fehlt -> weiter wie bisher
git -C "$D" rm -q ops/sync/verify-main.sh; c11=$(commit j11 signer); run; c12=$(commit j12 none); run
[ "$(applied)" = "$c12" ] && done_job j12 && ok "Prüfskript fehlt: weiter" || bad "Prüfskript fehlt"

[ $fail = 0 ] && echo "test_verify: alles ok" || { echo "FEHLER"; tail -20 "$S/sync.log"; exit 1; }
