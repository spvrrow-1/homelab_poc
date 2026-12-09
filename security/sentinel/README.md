# Sentinel – Mini-SIEM für die Pis

Meldet **sofort** (≤ 1 Min) ins Telegram-Thema `security`, wenn jemand Unbefugtes auf pi-base, pi-services oder im Tailnet ist.
Absender: Security-Bot (`bot-security.env`; Fallback Admin-Bot, dann ohne Knopf).
Format: `🚨 pi-base: SSH-Login pi von 100.64.0.20 (phone)` mit Knopf **„✅ war ich“**.
🚨 = Einbruchszeichen, ⚠️ = auffällig.

Ziel ist **wenig Fehlalarme**, nicht Vollständigkeit. Kein Wazuh/ELK (zu schwer für Pi 4/4 GB): nur Python-Standardbibliothek,
ein cron-Lauf pro Minute plus auf pi-base ein kleiner Köder-Prozess (CPU/RAM auf beiden Pis mit einem Einmal-Job gemessen).

## Was geprüft wird

| Baustein | Wo | Alarm bei | Zugang |
|---|---|---|---|
| Tailscale lokal | pi-base, jede Min | neues Gerät im Tailnet (`tailscale status`) | – |
| Tailscale-API | pi-base, alle 5 Min | neues Gerät/Nutzer, Rollenwechsel, ACL/Policy geändert, Einstellung geändert (z. B. Geräte-Freigabe aus), Key-Ablauf deaktiviert, Key abgelaufen, Gerät wartet auf Freigabe, Einträge im Konfigurations-Audit-Log | OAuth-Client nur lesend (unten) |
| Journal | beide, jede Min | erfolgreicher SSH-Login (Quelle + Gerätename), ≥ 5 Fehlversuche/10 Min je Quelle, sudo, su, Konsolen-Login | Gruppe `adm` (auf beiden Pis vorhanden) |
| Nutzer/Gruppen | beide | neuer Nutzer mit Login-Shell/uid 0, Nutzer neu in sudo/adm/docker/… | – |
| authorized_keys | beide | neuer Schlüssel, Schlüssel verliert Forced Command | – |
| Dateien (Hash) | beide | sshd_config(.d), sudoers(.d) (nur Zeitstempel, nicht lesbar), ld.so.preload, PAM sshd/sudo, /etc/crontab, cron.d, ~/.bashrc, ~/.profile, ~/.ssh/rc, ~/.config/homelab/*, neue systemd-Units/cron.daily-Skripte | – |
| crontab | beide | neue Zeile, die kein Repo-Projekt aufruft; verdächtige Zeile (curl\|sh, /dev/tcp, …) immer | – |
| Ports | beide | neuer lauschender TCP-Port (zwei Läufe hintereinander; ohne Lab 2222, Köder, Tailscale-PeerAPI, Ports von Repo-Containern) | – |
| Docker | beide | neuer Container, der nicht aus einer Repo-Compose-Datei stammt; Container mit privileged, docker.sock, pid=host, SYS_ADMIN, Mount von / | docker-Gruppe |
| Köder-Ports | pi-base | jede Verbindung auf **`<PI_BASE_TS_IP>`**:2223 (SSH), 8081 (HTTP-Admin), 3389 (RDP), 5900 (VNC) – nur Tailscale-IP, 2222 bleibt dem Lab | – |
| AdGuard | pi-base, jede Min | DNS-Anfrage an Malware/Phishing/C2 (Safe Browsing oder Sicherheits-Blockliste): blockiert = ⚠️ max. 1× je Domain (eTLD+1, alle Geräte) und 24 h, Wiederholungen nur als Zähler in `/alarme`; NICHT blockiert = 🚨. DNS-Client, der kein bekanntes Tailscale-Gerät ist | `adguard.env` |
| pi-services-Abgleich | pi-base, alle 5 Min | Wächter auf pi-services läuft nicht mehr (> 15 Min); übernimmt pi-services-Alarme in die pi-base-DB (Wochenbericht, `/alarme`) | `agent.sh sentinel` |

Erste Runde jedes Bausteins = **Basis**, kein Alarm. Gleicher Alarm max. 1× in 30 Min (Wiederholungen zählen mit).

**Nie alarmiert:** Logins mit Schlüsseln, die in `authorized_keys` einen Forced Command haben (Admin-Agent,
Backup – die können keine Shell öffnen), Quellen/Schlüssel aus `ssh_allow_sources`/`ssh_allow_fingerprints`,
sudo ohne Terminal für `sudo -l` und reboot/poweroff (Admin-Bot), Container aus Repo-Compose-Dateien, crontab-Zeilen
der Repo-Projekte, eigene Änderungen über `setsecret.sh tailscale|adguard` und `agent.sh security-token`.

Deine eigenen SSH-Logins (Handy, Laptop) melden sich – einmal „✅ war ich“ (24 h) oder den Schlüssel dauerhaft in
`ssh_allow_fingerprints` eintragen (Fingerprint: `ssh-keygen -lf <key>.pub`).

## Security-Bot

- **Knopf „✅ war ich“**: `security/radar/bot.py` leitet `sn:…` über seinen Dispatcher an `core.on_callback(q)`; die Quelle
  (`ssh:<ip>`, `sudo:<user>`, `honeypot:<ip>`, `login:<user>`) ist danach 24 h still. DNS-Treffer tragen
  **„✅ kenne ich“**: die Domain kommt dauerhaft auf `~/sentinel-data/dns-allow.txt` (eine Domain je Zeile, von Hand
  editierbar; bewusst nicht in `~/.config/homelab`, dort meldet Sentinel jede Änderung).
  Knöpfe an pi-services-Alarmen gibt pi-base per `agent.sh sentinel ok <id>` an pi-services weiter.
- **`/mode` → 🔕 1 h**: ⚠️-Meldungen kommen dann **ohne Ton**. 🚨 Einbruchsalarme sind **nie** stumm.
- **`/alarme`** zeigt die letzten Alarme aus `~/sentinel-data/sentinel.db` (pi-base inkl. übernommener pi-services-Alarme),
  `/status` die Zahl der letzten 24 h / 7 Tage. Kein eigener Sentinel-Befehl nötig.
- pi-services sendet seine Alarme **selbst** über denselben Bot ins selbe Thema (Token + Thema-ID kommen einmalig per
  Einmal-Job über `agent.sh security-token`; bis dahin über den Admin-Bot ohne Knopf).

DB: `~/sentinel-data/sentinel.db`, Tabelle `alerts` (`ts` = Unix-Zeit, `host`, `kind`, `sev`, `text`, `repeats`) –
gelesen von `security/report` (Wochenbericht) und dem Security-Bot. Namen nicht ändern.

## Befehle

```
python3 ~/homelab/security/sentinel/sentinel.py status          # eine Zeile Stand (auch im Status-Branch)
python3 ~/homelab/security/sentinel/sentinel.py alerts 20       # letzte Alarme
python3 ~/homelab/security/sentinel/sentinel.py allow ssh:100.64.0.20 24   # Quelle 24 h still (= „✅ war ich“)
python3 ~/homelab/security/sentinel/sentinel.py simulate 168    # Fehlalarm-Probe über 7 Tage Journal, sendet nichts
python3 ~/homelab/security/sentinel/sentinel.py run --dry       # Trockenlauf, sendet nichts
bash ~/homelab/ops/tools/setsecret.sh tailscale            # OAuth-Client (nur lesen) eintragen
bash ~/homelab/ops/tools/setsecret.sh adguard              # AdGuard-Login eintragen
```

Journal nicht lesbar (Status „nicht lesbar“)? → `sudo bash ~/homelab/ops/tools/secreport-setup.sh` (Gruppe systemd-journal).
Lokale Anpassungen (ohne Repo): `~/.config/homelab/sentinel.json`, z. B.
`{"ssh_allow_sources": ["100.64.5.0/32"], "known_ports": ["0.0.0.0:9000"]}` (Schlüssel siehe `core.DEFAULTS`).

## Tailscale-OAuth-Client anlegen (nur lesend)

Laut Tailscale-Doku (Stand 11/2026): Seite **Trust credentials** → Knopf **Credential** → **OAuth** → je Bereich
**Read** oder **Write** wählen → **Generate credential** → Client-ID und Secret kopieren (Secret wird nur einmal gezeigt) → **Done**.

1. https://login.tailscale.com/admin/settings/trust-credentials öffnen (Admin-Konsole → Settings → Trust credentials).
   Die genaue URL und die Beschriftung der Bereiche in der Oberfläche: **nicht geprüft** (nur die Doku).
2. **Credential** → **OAuth**.
3. Nur **Read** anhaken, kein Write – für diese Scopes (Namen aus der Doku geprüft):
   - `devices:core:read` – Geräteliste (Pflicht)
   - `users:read` – Nutzer und Rollen
   - `policy_file:read` – ACL/Policy-Datei; verlangt laut Doku zusätzlich `devices:core:read` und `devices:posture_attributes:read`
   - `devices:posture_attributes:read`
   - `feature_settings:read` – Tailnet-Einstellungen (`/settings`)
   - `logs:configuration:read` – Konfigurations-Audit-Log
   - Alternative: `all:read` (alle Lese-Endpunkte, auch künftige) – bequemer, aber mehr als nötig.
4. **Generate credential**, Client-ID und Secret kopieren.
5. Auf pi-base: `bash ~/homelab/ops/tools/setsecret.sh tailscale` → Client-ID einfügen, Secret einfügen.
   Das Skript holt ein Token, lehnt Clients mit Schreib-Scope ab (falls die Antwort Scopes nennt) und prüft jeden Bereich
   („✅ Geräte lesbar“ …). Erst dann wird gespeichert. Access-Tokens gelten 1 h und werden zwischengespeichert.

## Grenzen (ehrlich)

- **Handy und Laptop nur indirekt:** neue/fremde Geräte im Tailnet, Audit-Log, DNS-Anfragen über AdGuard. Auf den Geräten
  selbst läuft nichts. Malware auf dem Handy,
  die kein AdGuard nutzt (eigenes DNS/DoH), sieht Sentinel nicht.
- **„Login von unbekanntem Ort“ fehlt:** Ort/IP zu Tailscale-Logins nutzt Sentinel nicht (ob die API sie liefert: nicht geprüft); Änderungen über die
  Admin-Konsole stehen im Audit-Log und werden gemeldet. Fehlgeschlagene Logins sieht nur dein Identitäts-Anbieter.
- **Wer root auf einem Pi hat, kann Sentinel abschalten** oder die DB ändern. pi-services-Ausfall merkt pi-base (> 15 Min);
  einen stillen Ausfall von pi-base selbst merkt Sentinel nicht (Uptime Kuma auch nicht – läuft auf pi-base).
- sudoers/sudoers.d: nicht lesbar → nur Zeitstempel/Größe. Crontabs anderer Nutzer und root: nicht lesbar.
- Repo-Zeilen in der crontab und Repo-Container gelten als bekannt – wer das nachahmt, fällt nur über „verdächtig“-Muster auf.
- Prüfung im Minutentakt; ein sehr kurzer Container/Port dazwischen kann durchrutschen.
- AdGuard meldet nur, was eine **Sicherheits**-Blockliste oder Safe Browsing blockt, und nur für Geräte, die AdGuard als DNS nutzen.
- Köder-Ports nur > 1024 (ohne root). Wenn du selbst pi-base scannst (z. B. Lab-Übung mit nmap auf die Tailscale-IP), kommt
  ein Alarm – „✅ war ich“.
- Köder-Datei bewusst weggelassen: Backup und andere Dienste lesen Dateien ständig (Fehlalarme).
- „✅ war ich“ auf einen pi-services-Alarm braucht die SSH-Verbindung pi-base → pi-services; ist sie weg, kommt „nicht erreichbar“.

## Empfehlungen, die du selbst einschalten solltest

1. **2FA beim Identitäts-Anbieter** deines Tailscale-Logins (Google/GitHub/Microsoft …).
2. **Device approval** (Admin-Konsole → Settings → Device management) – falls im Plan verfügbar, nicht geprüft.
   Dann meldet Sentinel „Gerät wartet auf Freigabe“, bevor es ins Netz kommt.
3. **Tailnet Lock** – falls im Plan verfügbar, nicht geprüft.
4. **Key-Ablauf an** für Handy und Laptop (Pis dürfen „disable key expiry“ behalten).
5. **Geräte, die man abgibt, vorher aus dem Tailnet entfernen** (Admin-Konsole → Machines → Remove).
6. **AdGuard:** Filter → DNS-Blocklisten → Hinzufügen → aus Liste eine Sicherheitsliste (z. B. „HaGeZi's Threat
   Intelligence Feeds“); in Tailscale → DNS die Tailscale-IP von pi-base als Nameserver mit „Override local DNS“, falls noch nicht.
