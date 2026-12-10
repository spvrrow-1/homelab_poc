#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Lokaler Test für offsite.sh + offsite-restore-test.sh (ohne restic, ohne B2, ohne Telegram):
#   bash ops/backup/test_offsite.sh
# Ein Fake-restic speichert „Snapshots“ als Ordnerkopien und protokolliert alle Aufrufe.
set -uo pipefail
D=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
ok() { echo "ok  $*"; }
mkdir -p "$T/bin" "$T/conf" "$T/data" "$T/repo/snaps" "$T/root"
KID=000fakeKeyIdForTests0001; KEY=K000NotARealAppKeyForTests; PASS=NotARealRepoPasswordForTests
cat > "$T/bin/restic" <<'X'
#!/usr/bin/env bash
R=$FAKE_REPO
echo "$* | key=${AWS_ACCESS_KEY_ID:+set} secret=${AWS_SECRET_ACCESS_KEY:+set} pass=${RESTIC_PASSWORD:+set} repo=$RESTIC_REPOSITORY gmp=${GOMAXPROCS:-}" >> "$R/calls"
while [ $# -gt 0 ]; do case "$1" in -o|--limit-upload|--limit-download) shift 2;; *) break;; esac; done
cmd=$1; shift
[ "${FAKE_FAIL:-}" = "$cmd" ] && { echo "Fatal: $cmd failed, secret was $AWS_SECRET_ACCESS_KEY and $RESTIC_PASSWORD" >&2; exit 1; }
case "$cmd" in
  version) echo "restic 0.16.4 (fake)";;
  cat) [ -f "$R/config" ] || { echo "Fatal: unable to open config file: Stat: The specified key does not exist." >&2
         echo "Is there a repository at the following location?" >&2; exit 1; };;
  init) touch "$R/config"; echo "created restic repository";;
  unlock) ;;
  backup)
    [ -n "${FAKE_SLEEP:-}" ] && sleep "$FAKE_SLEEP"
    paths=(); for a in "$@"; do case "$a" in /*) paths+=("$a");; esac; done
    n=$(( $(ls "$R/snaps" | grep -c meta) + 1 )); id=$(printf '%08x' $n)
    for p in "${paths[@]}"; do mkdir -p "$R/snaps/$id$(dirname "$p")"; cp -a "$p" "$R/snaps/$id$p"; done
    printf '%s\n' "${paths[@]}" > "$R/snaps/$id.meta"
    echo '{"message_type":"status","percent_done":0.5}'
    echo "{\"message_type\":\"summary\",\"files_new\":12,\"files_changed\":3,\"data_added\":1310720,\"total_files_processed\":40,\"total_bytes_processed\":5242880,\"snapshot_id\":\"${id}ffffffffffffff\"}"
    if [ -n "${FAKE_RC:-}" ]; then exit "$FAKE_RC"; fi;;
  forget) echo "removed 0 snapshots";;
  snapshots) python3 - "$R/snaps" <<'P'
import json, os, sys
d = sys.argv[1]; out = []
for f in sorted(os.listdir(d)):
    if f.endswith(".meta"):
        i = f[:-5]; out.append(dict(id=i + "ffff", short_id=i, time=f"2026-12-{6 + int(i, 16):02d}T04:15:00+01:00",
                                    paths=open(os.path.join(d, f)).read().split(), hostname="pi-base", tags=["homelab"]))
print(json.dumps(out))
P
  ;;
  check) echo "no errors were found";;
  restore) id=$1; shift; [ "$1" = --target ] && cp -a "$R/snaps/$id/." "$2/";;
  *) echo "unbekannt $cmd" >&2; exit 2;;
esac
X
chmod +x "$T/bin/restic"
echo 35000 > "$T/temp"

# lokale Stände wie von run.sh (MANIFEST + SQLite) bauen: echter bk.py-Stand
H=$T/home; mkdir -p "$H/.config/homelab" "$H/sentinel-data" "$H/.ssh" "$H/.homelab-state"
echo "TOKEN=x" > "$H/.config/homelab/bot-admin.env"
python3 -c "import sqlite3;c=sqlite3.connect('$H/sentinel-data/alerts.db');c.execute('create table t(x)');c.executemany('insert into t values(?)',[(i,) for i in range(500)]);c.commit()"
for i in $(seq 1 30); do echo "datei $i" > "$H/sentinel-data/f$i.txt"; done
items='[dict(kind="dir", src=H/".config/homelab", dst="home/.config/homelab"), dict(kind="dir", src=H/"sentinel-data", dst="home/sentinel-data")]'
mk() {  # mk <host> <datum>
  HOME=$H python3 -c "
import sys; sys.path.insert(0, '$D'); import bk; from pathlib import Path; H=Path('$H')
st = bk.stage('$1', '$T/root/$1/$2', $items); assert st['ok'], st"
}
TODAY=$(date +%F); Y=$(date -d yesterday +%F); OLD=$(date -d '-5 days' +%F)
mk pi-base "$Y"; mk pi-base "$TODAY"; mk pi-services "$TODAY"

run() {   # [VAR=wert] run <skript> [args]: gemeinsame Test-Umgebung
  PATH="$T/bin:$PATH" FAKE_REPO="$T/repo" OFFSITE_CONF="$T/conf" OFFSITE_DATA="$T/data" BACKUP_ROOT="$T/root" \
      OFFSITE_NOTIFY=0 OFFSITE_TEMP_FILE="$T/temp" OFFSITE_TEMP_WAIT=0 bash "$D/$1" "${@:2}"
}

# 1) ohne Secrets: nichts tun, einmal melden
out=$(run offsite.sh); [ $? = 0 ] || fail "ohne Secrets Exit != 0"
[[ "$out" == *"TG: B2 nicht eingerichtet: bash ~/homelab/ops/tools/setsecret.sh b2"* ]] || fail "Hinweis fehlt: $out"
[ ! -e "$T/repo/calls" ] || fail "restic trotz fehlender Secrets aufgerufen"
out=$(run offsite.sh); [[ "$out" != *"TG:"* ]] || fail "Hinweis zweimal"
python3 "$D/offsite.py" status | grep -q "inaktiv" || OFFSITE_DATA=$T/data python3 "$D/offsite.py" status | grep -q inaktiv || fail "Status inaktiv"
ok "ohne Secrets: inaktiv, Hinweis genau einmal, kein restic-Aufruf"
out=$(run offsite-restore-test.sh); [ $? = 0 ] && [[ "$out" != *"TG:"* ]] && [ ! -e "$T/repo/calls" ] || fail "Restore-Test ohne Secrets"
ok "Restore-Test ohne Secrets: still"

# 2) nur b2 da -> Hinweis restic
printf 'B2_KEY_ID=%s\nB2_APP_KEY=%s\nB2_BUCKET=example-backup\nB2_S3_ENDPOINT=https://s3.eu-central-003.backblazeb2.com\n' "$KID" "$KEY" > "$T/conf/b2.env"
out=$(run offsite.sh); [[ "$out" == *"TG: Offsite-Backup: Restic-Passwort fehlt"* ]] || fail "restic-Hinweis: $out"
printf 'RESTIC_PASSWORD=%s\n' "$PASS" > "$T/conf/restic.env"
ok "nur b2: Hinweis restic"

# 3) restic fehlt
out=$(RESTIC=gibtsnicht-restic run offsite.sh); [[ "$out" == *"TG: Offsite-Backup: restic fehlt: sudo apt install -y restic"* ]] || fail "restic fehlt: $out"
ok "restic fehlt: Hinweis"

# 4) --check zeigt nichts Geheimes
out=$(run offsite.sh --check)
[[ "$out" == *"b2: ok (Bucket example-backup)"* && "$out" == *"restic-Passwort: ok"* && "$out" == *"$TODAY"* ]] || fail "--check: $out"
[[ "$out" != *"$KEY"* && "$out" != *"$PASS"* && "$out" != *"$KID"* ]] || fail "--check zeigt Secret"
ok "--check"

# 5) erster echter Lauf: init, backup der neuesten Stände, forget, check
out=$(run offsite.sh); rc=$?
[ $rc = 0 ] || { echo "$out"; fail "Lauf Exit $rc"; }
C=$(cat "$T/repo/calls")
grep -q "^-o s3.connections=2 --limit-upload 1000 --limit-download 2500 init " <<<"$C" || fail "init fehlt"
grep -q "repo=s3:https://s3.eu-central-003.backblazeb2.com/example-backup" <<<"$C" || fail "Repo-URL"
grep -q "key=set secret=set pass=set" <<<"$C" || fail "Secrets nicht per Umgebung"
grep -q "gmp=2" <<<"$C" || fail "GOMAXPROCS"
b=$(grep " backup " <<<"$C")
[[ "$b" == *"--host pi-base --tag homelab $T/root/pi-base/$TODAY $T/root/pi-services/$TODAY "* ]] || fail "backup-Pfade: $b"
[[ "$b" != *"$Y"* ]] || fail "alter Stand mitgesichert"
grep -q "forget --group-by host,tags --tag homelab --keep-daily 7 --keep-weekly 8 --keep-monthly 12 --prune" <<<"$C" || fail "forget"
grep -q "check --read-data-subset=5%" <<<"$C" || fail "check"
[[ "$out" == *"TG: 💾 Offsite B2: Snapshot 00000001 · +1,2 MB hochgeladen · 1 Snapshots · Prüfung 5 % ok"* ]] || fail "Meldung: $out"
grep -rqF -e "$KEY" -e "$PASS" -e "$KID" "$T/data" && fail "Secret in backup-data"
OFFSITE_DATA=$T/data python3 "$D/offsite.py" status | grep -q "OK – Snapshot 00000001" || fail "Status OK"
ok "Lauf: init + backup (nur neueste Stände) + forget/prune + check 5 %, Meldung, keine Secrets in Dateien"

# 6) zweiter Lauf: kein init mehr
: > "$T/repo/calls"; out=$(run offsite.sh) || fail "zweiter Lauf"
grep -q " init" "$T/repo/calls" && fail "init doppelt"
[[ "$out" == *"2 Snapshots"* ]] || fail "zweiter Lauf Meldung: $out"
ok "zweiter Lauf: Repo vorhanden, kein init"

# 7) Fehler im backup -> ⚠️, Exit 1, Secrets gescrubbt
out=$(FAKE_FAIL=backup run offsite.sh); rc=$?
[ $rc = 1 ] && [[ "$out" == *"TG: ⚠️ Offsite-Backup FEHLER: backup: Fatal: backup failed"* ]] || fail "Fehlerfall: $out"
[[ "$out" != *"$KEY"* && "$out" != *"$PASS"* ]] || fail "Secret in Fehlermeldung"
grep -rqF -e "$KEY" -e "$PASS" "$T/data" && fail "Secret in backup-data nach Fehler"
OFFSITE_DATA=$T/data python3 "$D/offsite.py" status | grep -q "FEHLER" || fail "Status FEHLER"
ok "backup-Fehler: ⚠️, Exit 1, Secrets als *** ersetzt"
out=$(FAKE_FAIL=check run offsite.sh); [[ "$out" == *"FEHLER: check:"* ]] || fail "check-Fehler: $out"
ok "check-Fehler: ⚠️"

# 8) Exit 3 (einzelne Dateien unlesbar) -> Snapshot zählt, aber ⚠️-Hinweis
out=$(FAKE_RC=3 run offsite.sh); [ $? = 0 ] && [[ "$out" == *"TG: ⚠️ 💾 Offsite B2"*"einzelne Dateien nicht lesbar"* ]] || fail "Exit 3: $out"
ok "restic Exit 3: Hinweis statt Fehler"

# 9) zu heiß -> übersprungen; alter lokaler Stand -> Hinweis
echo 75000 > "$T/temp"; : > "$T/repo/calls"
out=$(run offsite.sh); [[ "$out" == *"FEHLER: übersprungen, Pi zu heiß (75 °C)"* ]] && ! grep -q backup "$T/repo/calls" || fail "Temperatur: $out"
echo 35000 > "$T/temp"
ok "Pi zu heiß: kein Upload, ⚠️"
( sleep 1.5; echo 85000 > "$T/temp" ) &
out=$(FAKE_SLEEP=4 OFFSITE_GUARD_EVERY=1 run offsite.sh); wait
[[ "$out" == *"FEHLER: abgebrochen, Pi zu heiß (85 °C)"* ]] || fail "Abbruch bei Hitze: $out"
echo 35000 > "$T/temp"
ok "Pi wird während des Laufs zu heiß: restic angehalten, ⚠️"
mv "$T/root/pi-services/$TODAY" "$T/root/pi-services/$OLD"
out=$(run offsite.sh); [[ "$out" == *"pi-services lokal 5 Tage alt"* ]] || fail "Alters-Hinweis: $out"
mv "$T/root/pi-services/$OLD" "$T/root/pi-services/$TODAY"
ok "veralteter lokaler Stand: Hinweis"

# 10) Restore-Test: zurückspielen, verify, Stichproben (vorher ein sauberer Lauf -> Snapshot 6)
run offsite.sh >/dev/null || fail "Lauf vor Restore-Test"
SN=$(ls "$T/repo/snaps" | sed -n 's/\.meta$//p' | sort | tail -1)
out=$(run offsite-restore-test.sh); rc=$?
[ $rc = 0 ] && [[ "$out" == *"TG: 🧪 Restore-Test B2 ok: Snapshot $SN"*"2 Stände"*"SQLite 2 ok"*"40/40 Stichproben gleich"* ]] || { echo "$out"; fail "Restore-Test"; }
ls "$T/data" | grep -q restore-test && fail "Temp-Verzeichnis nicht aufgeräumt"
ok "Restore-Test: ok, aufgeräumt"
# Snapshot beschädigen -> Fehler
echo kaputt > "$T/repo/snaps/$SN$T/root/pi-base/$TODAY/home/sentinel-data/f1.txt"
rm "$T/repo/snaps/$SN$T/root/pi-services/$TODAY/home/sentinel-data/f2.txt"
out=$(run offsite-restore-test.sh); rc=$?
[ $rc = 1 ] && [[ "$out" == *"TG: ⚠️ Restore-Test B2 FEHLER: Snapshot $SN"* && "$out" == *"fehlt: home/sentinel-data/f2.txt"* ]] || { echo "$out"; fail "Restore-Test erkennt Schaden nicht"; }
ok "Restore-Test: Beschädigung erkannt"
echo "test_offsite: alles ok"
