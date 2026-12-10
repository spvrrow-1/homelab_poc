#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Lokaler Test für ops/tools/setsecret-offsite.sh (b2, restic, hc) – ohne Netz (Fake-B2-API, Fake-curl):
#   bash ops/tools/test_setsecret_offsite.sh
set -uo pipefail
D=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d)
fail() { echo "FAIL: $*"; exit 1; }
ok() { echo "ok  $*"; }
mkdir -p "$T/bin" "$T/conf" "$T/home"
printf '#!/bin/sh\necho "${FAKE_HOST:-pi-base}"\n' > "$T/bin/hostname"
cat > "$T/bin/curl" <<'X'
#!/usr/bin/env bash
cat > /dev/null; cat "$FAKE_CURL_BODY" 2>/dev/null
X
chmod +x "$T/bin/"*
# Fake-B2-API (authorize + list_buckets), Verhalten über Dateien in $T steuerbar
cat > "$T/b2.py" <<'P'
import http.server, json, os, sys
T = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, j):
        b = json.dumps(j).encode(); self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        import base64
        cred = base64.b64decode(self.headers.get("Authorization", "Basic ")[6:]).decode()
        if cred != "000fakekeyid:K000fakekey":
            return self._send(401, {"code": "unauthorized"})
        buckets = None if os.path.exists(T + "/b2.allbuckets") else [{"id": "b1", "name": "example-backup"}]
        self._send(200, {"accountId": "acc", "authorizationToken": "tok", "apiInfo": {"storageApi": {
            "apiUrl": f"http://127.0.0.1:{self.server.server_port}", "s3ApiUrl": "https://s3.eu-central-003.backblazeb2.com",
            "allowed": {"buckets": buckets, "capabilities": ["listBuckets", "listFiles", "readFiles", "writeFiles", "deleteFiles"]}}}})
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self._send(200, {"buckets": [{"bucketName": "example-backup", "bucketType": "allPrivate",
                                      "lifecycleRules": [{"fileNamePrefix": "", "daysFromHidingToDeleting": 1}]}]})
s = http.server.HTTPServer(("127.0.0.1", 0), H)
open(T + "/port", "w").write(str(s.server_port)); s.serve_forever()
P
python3 "$T/b2.py" "$T" & SRV=$!
trap 'kill $SRV 2>/dev/null; rm -rf "$T"' EXIT
for i in $(seq 1 50); do [ -s "$T/port" ] && break; sleep 0.1; done
export B2_API="http://127.0.0.1:$(cat "$T/port")"
S() {  # S <eingabe> <args>: setsecret.sh mit Fake-Umgebung
  printf '%b' "$1" | HOME="$T/home" PATH="$T/bin:$PATH" SETSECRET_CONF="$T/conf" SETSECRET_HOME="$D" \
    SENTINEL_DATA="$T/sentinel" bash "$D/ops/tools/setsecret.sh" "${@:2}" 2>&1
}

# ---- b2
out=$(S '000fakekeyid\nfalsch\n' b2); [[ "$out" == *"❌ Key abgelehnt"* ]] && [ ! -e "$T/conf/b2.env" ] || fail "b2 falscher Key: $out"
touch "$T/b2.allbuckets"
out=$(S '000fakekeyid\nK000fakekey\n' b2); [[ "$out" == *"ALLE Buckets"* ]] && [ ! -e "$T/conf/b2.env" ] || fail "b2 alle Buckets: $out"
rm "$T/b2.allbuckets"
out=$(S ' 000fakekeyid \nK000fakekey\n' b2)
[[ "$out" == *"✅ Key gilt nur für Bucket: example-backup"* && "$out" == *"✅ Bucket privat"* && "$out" == *"✅ Lifecycle"* ]] || fail "b2 ok: $out"
[[ "$out" != *"K000fakekey"* && "$out" != *"000fakekeyid"* ]] || fail "b2 zeigt Key"
[ "$(stat -c %a "$T/conf/b2.env")" = 600 ] || fail "b2.env Rechte"
grep -qx "B2_KEY_ID=000fakekeyid" "$T/conf/b2.env" && grep -qx "B2_BUCKET=example-backup" "$T/conf/b2.env" \
  && grep -qx "B2_S3_ENDPOINT=https://s3.eu-central-003.backblazeb2.com" "$T/conf/b2.env" || fail "b2.env Inhalt"
[[ "$out" == *"bash ~/homelab/ops/tools/setsecret.sh restic"* ]] || fail "b2: nächster Befehl restic fehlt: $out"
ok "b2: falscher Key/Key für alle Buckets abgelehnt, gültiger gespeichert (600), nächster Befehl"

# ---- restic
out=$(S '\nXXXX\n' restic); [[ "$out" == *"WERTLOS"* && "$out" == *"❌ Passt nicht"* ]] && [ ! -e "$T/conf/restic.env" ] || fail "restic falsche Kontrolle: $out"
out=$(S 'kurz\nkurz\n' restic); [[ "$out" == *"Zu kurz"* ]] && [ ! -e "$T/conf/restic.env" ] || fail "restic kurz: $out"
# zufälliges Passwort: Ausgabe abfangen, letzte 4 Zeichen zurückgeben (zweiter Aufruf mit bekannter Ausgabe)
mkfifo "$T/in"
( HOME="$T/home" PATH="$T/bin:$PATH" SETSECRET_CONF="$T/conf" SETSECRET_HOME="$D" SENTINEL_DATA="$T/sentinel" \
    bash "$D/ops/tools/setsecret.sh" restic < "$T/in" > "$T/out" 2>&1 ) & SP=$!
exec 7>"$T/in"; echo >&7
for i in $(seq 1 50); do grep -q "einmalig angezeigt" "$T/out" && sleep 0.2 && break; sleep 0.1; done
PW=$(awk '/einmalig angezeigt/{getline; getline; print $1}' "$T/out")
echo "${PW: -4}" >&7; exec 7>&-; wait $SP
[ ${#PW} -ge 30 ] || fail "zufälliges Passwort zu kurz: ${#PW}"
grep -qx "RESTIC_PASSWORD=$PW" "$T/conf/restic.env" || fail "restic.env: $(cat "$T/out")"
[ "$(stat -c %a "$T/conf/restic.env")" = 600 ] || fail "restic.env Rechte"
grep -q "sudo apt install -y restic" "$T/out" || command -v restic >/dev/null || fail "restic-Hinweis fehlt"
out=$(S 'N\n' restic); [[ "$out" == *"schon gesetzt"* && "$out" != *"$PW"* ]] || fail "restic überschreiben: $out"
grep -qx "RESTIC_PASSWORD=$PW" "$T/conf/restic.env" || fail "restic.env verändert"
ok "restic: Kontrolle der letzten 4 Zeichen, zufällig ≥ 30 Zeichen, 600, kein Überschreiben"

# ---- hc
U=https://hc-ping.com/00000000-0000-4000-8000-000000000000
out=$(S 'https://example.com/x\n' hc); [[ "$out" == *"Sieht nicht wie eine Ping-URL aus"* ]] || fail "hc Format: $out"
echo "not found" > "$T/body"
out=$(FAKE_CURL_BODY=$T/body S "$U\n" hc); [[ "$out" == *"kennt die URL nicht"* ]] && [ ! -e "$T/conf/hc-pi-base.env" ] || fail "hc unbekannt: $out"
printf OK > "$T/body"
out=$(FAKE_CURL_BODY=$T/body S "$U\n" hc-pi-services); [[ "$out" == *"gehört auf den Pi „pi-services“"* ]] || fail "hc falscher Pi: $out"
out=$(FAKE_CURL_BODY=$T/body S "$U/\n" hc-pi-base)
[[ "$out" == *"✅ geprüft"* && "$out" != *"$U"* ]] || fail "hc ok: $out"
grep -qx "HC_PING_URL=$U" "$T/conf/hc-pi-base.env" && [ "$(stat -c %a "$T/conf/hc-pi-base.env")" = 600 ] || fail "hc-pi-base.env"
out=$(FAKE_HOST=pi-services FAKE_CURL_BODY=$T/body S "$U\n" hc); [ -s "$T/conf/hc-pi-services.env" ] || fail "hc pi-services: $out"
ok "hc: Format, unbekannte URL, falscher Pi abgelehnt; gültige gespeichert (600), URL nie angezeigt"
out=$(S '' gibtsnicht); [[ "$out" == *"b2|restic|hc"* ]] || fail "Aufruf-Hilfe: $out"
ok "Hilfe nennt b2|restic|hc"
echo "test_setsecret_offsite: alles ok"
