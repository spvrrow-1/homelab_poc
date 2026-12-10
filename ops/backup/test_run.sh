#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Lokaler Ende-zu-Ende-Test für run.sh (ohne Pi, ohne Docker, ohne Telegram): bash ops/backup/test_run.sh
set -euo pipefail
D=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
H=$T/home; mkdir -p "$H" "$T/bin" "$T/root"
fail() { echo "FAIL: $*"; exit 1; }

# Fake-Werkzeuge
cat > "$T/bin/docker" <<EOF
#!/usr/bin/env bash
case "\$1" in
  cp) src=\${2#*:}; cp -a "$T/container\${src%/.}/." "\$3";;
  ps) echo "uptime-kuma	louislam/uptime-kuma:2	Up";;
  *) exit 1;;
esac
EOF
printf '#!/usr/bin/env bash\necho "30 3 * * * backup"\n' > "$T/bin/crontab"
chmod +x "$T/bin/"*
mkdir -p "$T/container/opt/adguardhome/conf"; echo "dns: x" > "$T/container/opt/adguardhome/conf/AdGuardHome.yaml"

# Fake-pi-base
mkdir -p "$H/.config/homelab" "$H/.ssh" "$H/.homelab-state/jobs-done" "$H/.homelab-state/status" \
         "$H/sentinel-data" "$H/pi-base/kuma" "$H/admin-data"
echo "TOKEN=geheim" > "$H/.config/homelab/bot-admin.env"; chmod 600 "$H/.config/homelab/bot-admin.env"
echo priv > "$H/.ssh/id_x"; echo pub > "$H/.ssh/id_x.pub"
echo done > "$H/.homelab-state/jobs-done/001.sh"; echo s > "$H/.homelab-state/status/STATUS.md"
dd if=/dev/urandom of="$H/sentinel-data/gross.bin" bs=1M count=2 status=none
echo x > "$H/sentinel-data/run.lock"
python3 - "$H" <<'PY'
import sqlite3, sys
h = sys.argv[1]
for p, wal in ((h + "/sentinel-data/sentinel.db", False), (h + "/pi-base/kuma/kuma.db", True)):
    c = sqlite3.connect(p)
    if wal: c.execute("pragma journal_mode=wal")
    c.execute("create table t(x)"); c.executemany("insert into t values (?)", [(i,) for i in range(2000)]); c.commit(); c.close()
PY

# Fake-pi-services-Staging (gleicher Code wie auf dem Pi)
W=$T/whome; mkdir -p "$W/sentinel-data" "$W/.config/homelab" "$W/.ssh" "$W/.homelab-state"
echo "TOKEN=x" > "$W/.config/homelab/bot-security.env"
python3 -c "import sqlite3;c=sqlite3.connect('$W/sentinel-data/sentinel.db');c.execute('pragma journal_mode=wal');c.execute('create table a(x)');c.commit();c.close()"
HOME=$W PATH=$T/bin:$PATH python3 "$D/bk.py" stage pi-services "$T/wstaging" >/dev/null

run() { HOME=$H PATH=$T/bin:$PATH BACKUP_ROOT=$T/root BACKUP_NOTIFY=0 REMOTE_SRC=$T/wstaging/ bash "$D/run.sh"; }
run > "$T/log1" || { cat "$T/log1"; fail "erster Lauf"; }
DATE=$(date +%F); S=$T/root/pi-base/$DATE
[ -f "$S/home/sentinel-data/sentinel.db" ] || fail "sentinel.db fehlt"
[ ! -e "$S/home/sentinel-data/run.lock" ] || fail "lock mitkopiert"
[ -f "$S/home/pi-base/kuma/kuma.db" ] || fail "kuma.db fehlt"
[ ! -e "$S/home/pi-base/kuma/kuma.db-wal" ] || fail "wal mitkopiert"
[ ! -e "$S/home/.ssh/id_x" ] || fail "privater Schlüssel gesichert"
[ -f "$S/home/.ssh/id_x.pub" ] || fail "pub fehlt"
[ ! -e "$S/home/.homelab-state/status" ] || fail "status mitkopiert"
[ -f "$S/home/pi-base/adguard/conf/AdGuardHome.yaml" ] || fail "adguard fehlt"
[ "$(stat -c %a "$S/home/.config/homelab/bot-admin.env")" = 600 ] || fail "Rechte env"
[ "$(stat -c %a "$T/root/pi-base")" = 700 ] || fail "Rechte Host-Ordner"
W2=$T/root/pi-services/$DATE
[ -f "$W2/home/sentinel-data/sentinel.db" ] && [ -f "$W2/home/.config/homelab/bot-security.env" ] || fail "pi-services unvollständig"
[ ! -e "$W2/home/sentinel-data/sentinel.db-wal" ] || fail "wal mitkopiert (pi-services)"
grep -q "verify .*SQLite integrity ok" "$T/log1" || fail "verify fehlt im Log"
python3 -c "import json;j=json.load(open('$T/root/.last.json'));assert j['ok'],j" || fail ".last.json"
BACKUP_ROOT=$T/root python3 "$D/bk.py" status "$T/root" | grep -q ", OK$" || fail "status"

# „gestern“ simulieren -> zweiter Lauf muss hart verlinken
Y=$(date -d yesterday +%F)
mv "$S" "$T/root/pi-base/$Y"; mv "$W2" "$T/root/pi-services/$Y"
echo neu > "$H/admin-data/neu.txt"
run > "$T/log2" || { cat "$T/log2"; fail "zweiter Lauf"; }
a=$(stat -c %i "$T/root/pi-base/$Y/home/sentinel-data/gross.bin"); b=$(stat -c %i "$S/home/sentinel-data/gross.bin")
[ "$a" = "$b" ] || fail "kein Hardlink"
a=$(stat -c %i "$T/root/pi-base/$Y/home/sentinel-data/sentinel.db"); b=$(stat -c %i "$S/home/sentinel-data/sentinel.db")
[ "$a" = "$b" ] || fail "unveränderte SQLite-Kopie nicht verlinkt"
[ -f "$S/home/admin-data/neu.txt" ] || fail "neue Datei fehlt"
grow=$(grep "pi-base: Stand" "$T/log2" | sed -E 's/.*Zuwachs ([0-9]+) KB.*/\1/')
[ "$grow" -lt 200 ] || fail "Zuwachs zu groß: $grow KB"

# gleicher Tag nochmal: ersetzt den Tagesstand
run > "$T/log3" || { cat "$T/log3"; fail "dritter Lauf"; }
[ "$(ls "$T/root/pi-base" | grep -c "^20")" = 2 ] || fail "Anzahl Stände"
ls -a "$T/root/pi-base" | grep -q incomplete && fail "Rest .incomplete"

# Fehlerfall: Quelle pi-services fehlt -> FEHLER, Exit 1, Status FEHLER
if HOME=$H PATH=$T/bin:$PATH BACKUP_ROOT=$T/root BACKUP_NOTIFY=0 REMOTE_SRC=$T/gibtsnicht/ bash "$D/run.sh" > "$T/log4"; then fail "Fehler nicht erkannt"; fi
grep -q "Backup FEHLER" "$T/log4" || fail "keine Fehlermeldung"
python3 "$D/bk.py" status "$T/root" | grep -q "FEHLER" || fail "status FEHLER"
# nicht beschreibbares Ziel
if HOME=$H BACKUP_ROOT=$T/nichtda BACKUP_NOTIFY=0 bash "$D/run.sh" > "$T/log5"; then fail "Ziel fehlt nicht erkannt"; fi
grep -q "backup-perms.sh" "$T/log5" || fail "Hinweis sudo fehlt"
echo "test_run: alles ok"; cat "$T/log1"; grep "Stand" "$T/log2"; cat "$T/log4"
