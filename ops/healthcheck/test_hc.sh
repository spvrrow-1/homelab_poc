#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Lokaler Test für ops/healthcheck/hc.sh (ohne Netz, ohne Docker): bash ops/healthcheck/test_hc.sh
set -uo pipefail
D=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
ok() { echo "ok  $*"; }
U=https://hc-ping.com/00000000-0000-4000-8000-000000000000
mkdir -p "$T/bin" "$T/conf" "$T/st" "$T/repo/.git" "$T/sentinel"
# Fake-curl: protokolliert die per -K gelesene Konfiguration (stdin) und die Kommandozeile getrennt
cat > "$T/bin/curl" <<X
#!/usr/bin/env bash
echo "ARGS: \$*" >> "$T/curl.args"; cat >> "$T/curl.cfg"; echo "---" >> "$T/curl.cfg"
[ -e "$T/curl.fail" ] && exit 6; exit 0
X
printf '#!/bin/sh\n[ -e "%s/docker.down" ] && exit 1; exit 0\n' "$T" > "$T/bin/docker"
chmod +x "$T/bin/"*
touch "$T/repo/.git/FETCH_HEAD"
python3 -c "
import sqlite3,time,json; c=sqlite3.connect('$T/sentinel/sentinel.db'); c.execute('create table kv(k text primary key, v text)')
c.execute('insert into kv values(?,?)',('last_run',json.dumps(int(time.time())))); c.commit()"
run() {   # run <host> [args]
  HC_HOST=$1 HC_CONF="$T/conf" HC_STATE="$T/st" HC_REPO="$T/repo" SENTINEL_DATA="$T/sentinel" \
    HC_CURL="$T/bin/curl" HC_DOCKER="$T/bin/docker" bash "$D/hc.sh" "${@:2}"
}

out=$(run pi-base); [ -z "$out" ] && [ ! -e "$T/curl.cfg" ] || fail "ohne Secret: $out"
ok "ohne Ping-URL: nichts"
out=$(run pi-base --dry); [[ "$out" == *"hc: fehlt -> bash ~/homelab/ops/tools/setsecret.sh hc"* && "$out" == *"Kernchecks: ok"* ]] || fail "--dry: $out"
ok "--dry ohne Secret"

echo "HC_PING_URL=$U" > "$T/conf/hc-pi-base.env"
out=$(run pi-base); [ -z "$out" ] || fail "Ausgabe bei ok: $out"
grep -q "url = \"$U\"" "$T/curl.cfg" && grep -q 'data-binary = "pi-base ok"' "$T/curl.cfg" || fail "Ping-Konfig: $(cat "$T/curl.cfg")"
grep -q "hc-ping" "$T/curl.args" && fail "URL auf der Kommandozeile"
ok "Checks ok: Ping, URL nur über stdin"
out=$(run pi-base --dry); [[ "$out" == *"hc: ok (Ping-URL hinterlegt)"* && "$out" != *"$U"* ]] || fail "--dry mit Secret: $out"
ok "--dry zeigt URL nicht"

# rot: sync alt + docker weg -> kein Ping; nach 3 Läufen einmal /fail
: > "$T/curl.cfg"; touch -d '-30 min' "$T/repo/.git/FETCH_HEAD"; touch "$T/docker.down"
o1=$(run pi-base); o2=$(run pi-base)
[ ! -s "$T/curl.cfg" ] || fail "Ping trotz roter Checks"
[[ "$o1" == *"rot (1): sync: letzter Abruf vor 30 Min; docker antwortet nicht"* ]] || fail "Log rot: $o1"
o3=$(run pi-base); grep -q "url = \"$U/fail\"" "$T/curl.cfg" || fail "/fail fehlt"
grep -q 'data-binary = "pi-base: sync: letzter Abruf vor 30 Min; docker antwortet nicht"' "$T/curl.cfg" || fail "/fail-Grund"
: > "$T/curl.cfg"; run pi-base >/dev/null; [ ! -s "$T/curl.cfg" ] || fail "/fail mehrfach"
[[ "$o1$o2$o3" != *"$U"* ]] || fail "URL im Log"
ok "rote Checks: kein Ping, nach 15 Min einmal /fail mit Grund"
touch "$T/repo/.git/FETCH_HEAD"; rm "$T/docker.down"
out=$(run pi-base); [[ "$out" == *"wieder ok (nach 4 roten Läufen)"* ]] && grep -q 'pi-base ok' "$T/curl.cfg" || fail "Erholung: $out"
ok "Erholung: Ping + Logzeile"

# Sentinel alt (nur pi-base relevant)
python3 -c "
import sqlite3,time,json; c=sqlite3.connect('$T/sentinel/sentinel.db'); c.execute('update kv set v=? where k=?',(json.dumps(int(time.time())-1500),'last_run')); c.commit()"
out=$(run pi-base); [[ "$out" == *"sentinel: letzter Lauf vor 25 Min"* ]] || fail "sentinel: $out"
echo "HC_PING_URL=$U" > "$T/conf/hc-pi-services.env"; : > "$T/curl.cfg"; rm -f "$T/st/hc.fails"
out=$(run pi-services); [ -z "$out" ] && grep -q 'pi-services ok' "$T/curl.cfg" || fail "pi-services ohne Sentinel-Check: $out"
ok "Sentinel-Check nur auf pi-base"

# Platte voll
out=$(HC_DF_LIMIT=0 run pi-services); [[ "$out" == *"disk: / "* ]] || fail "disk: $out"
ok "Platte voll: rot"
# Netz weg: Ping scheitert -> eine Logzeile, nicht jedes Mal
touch "$T/curl.fail"; o1=$(run pi-services); o2=$(run pi-services)
[[ "$o1" == *"Ping nicht zustellbar"* && -z "$o2" ]] || fail "Netz weg: $o1 / $o2"
ok "Ping nicht zustellbar: einmal geloggt"
echo "test_hc: alles ok"
