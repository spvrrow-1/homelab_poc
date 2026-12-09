# Backup (nächtlich, pi-base)

Code: `ops/backup/` · Ziel: `/srv/backup/<host>/<YYYY-MM-DD>/` auf der SSD von pi-base · Status: Zeile „Backup: …“ im
Status-Branch `status-pi-base`, Fehler sofort per Telegram (Admin-Bot, Thema System), sonntags eine Kurzzeile.

## Ablauf

| Zeit | Host | Was |
|---|---|---|
| 03:15 | pi-services | `bk.py stage pi-services ~/backup-staging` – konsistente Kopie aller Daten (cron, `ops/backup/install-pi-services.sh`) |
| 03:30 | pi-base | `ops/backup/run.sh`: eigenes Staging → Stand `pi-base/<Datum>`, dann Staging von pi-services per rsync/SSH holen → Stand `pi-services/<Datum>`, prüfen, rotieren, melden |

- **SQLite** wird nie als Datei kopiert, sondern immer über die Online-Backup-API (`sqlite3.Connection.backup`, Quelle
  nur lesend geöffnet). Die Dienste laufen weiter, es entsteht ein konsistenter Snapshot inkl. WAL-Inhalt; `-wal`/`-shm`
  werden nicht gesichert. Kann der Host eine DB nicht lesen, läuft dieselbe Backup-API im Container
  (`docker exec … python3`, dann `docker cp`) – vorgesehen für `kuma.db`.
- Jede SQLite-Kopie wird mit `PRAGMA integrity_check` geprüft (beim Staging und nochmals im fertigen Stand).
  Jeder Stand enthält `MANIFEST.tsv` (Datei, Größe, Art) und `.stage-status.json`; `bk.py verify` prüft beides.
- **Stände** entstehen mit `rsync -a --link-dest=<letzter Stand>`: unveränderte Dateien sind Hardlinks, ein Stand
  kostet nur die geänderten Dateien. Ein zweiter Lauf am selben Tag ersetzt den Tagesstand.
- **Aufbewahrung:** die 14 neuesten Stände + je Kalenderwoche der Sonntagsstand für die 8 neuesten Wochen.
  Fallen Backups aus, bleiben ältere Stände stehen. Gelöscht werden nur Ordner `YYYY-MM-DD` direkt in
  `/srv/backup/<host>/` (`bk.py rotate`, Tests in `ops/backup/test_bk.py`).
- **pi-services nur lesend:** pi-base verbindet sich mit `~/.ssh/backup_pi_services` zu `PI_SERVICES_SSH`
  (aus `~/.config/homelab/homelab.env`). Auf pi-services steht der Schlüssel mit
  `command="/usr/bin/rrsync -ro ~/backup-staging",restrict` in `authorized_keys` (eingetragen von
  `ops/sync/apply-pi-services.sh` aus `ops/backup/backup_key.pub`): nur rsync-Lesen dieses einen Ordners, keine Shell,
  keine Weiterleitungen. Ist das Staging älter als 6 h oder fehlerhaft, meldet pi-base einen Fehler.
- Rechte: `/srv/backup/<host>` und alle Stände `700` (sie enthalten Secrets), Dateien behalten ihre Rechte (`.env` 600).

## Was gesichert wird (`ops/backup/bk.py`, Funktion `spec`)

| im Stand | Quelle | Hinweis |
|---|---|---|
| `home/.config/homelab/` | `~/.config/homelab` | Bot-Tokens/API-Keys – bleiben lokal auf der SSD |
| `home/<dienst>-data/` | `~/sentinel-data`, `~/security-data`, `~/secreport-data`, `~/admin-data`, `~/lab-data` (falls vorhanden) | SQLite per Backup-API; `*.lock` nicht |
| `home/pi-base/kuma/` (nur pi-base) | `~/pi-base/kuma` | `kuma.db` per Backup-API (Container läuft weiter) |
| `home/pi-base/adguard/conf/` (nur pi-base) | `adguard:/opt/adguardhome/conf` | per `docker cp`, weil `AdGuardHome.yaml` root/600 ist |
| `home/.ssh/` | `~/.ssh` | nur `*.pub`, `authorized_keys`, `known_hosts`, `config` |
| `home/.homelab-state/` | `~/.homelab-state` ohne `status/` | v. a. `jobs-done/` + `applied`: verhindert, dass nach einem Restore alle Einmal-Jobs erneut laufen |
| `crontab.txt`, `docker.txt` | `crontab -l`, `docker ps -a` | Container-Name, Image, Status |

## Was NICHT gesichert wird – und warum

| Was | Warum |
|---|---|
| Private SSH-Schlüssel | Eine Kopie auf derselben Platte schützt vor nichts (Platte weg = Schlüssel weg), vergrößert aber die Angriffsfläche. Neu erzeugen dauert 1 Minute, siehe unten. |
| `~/homelab`, `~/pi-base/*.yml` | Steht im Repo, `homelab-sync` spielt es ein. |
| `~/pi-base/adguard/work/` | Querylog und Statistik, root-only; ohne Wert für einen Restore. |
| `*.lock`, `~/.homelab-state/status/` | Werden neu erzeugt. |
| Docker-Images | Werden beim `docker compose up` neu geladen/gebaut; welches Image lief, steht in `docker.txt`. |

## Restore

Immer erst den gewünschten Stand wählen: `ls /srv/backup/pi-base/` bzw. `ls /srv/backup/pi-services/`.
Vorher prüfen: `python3 ~/homelab/ops/backup/bk.py verify /srv/backup/pi-base/<Datum>` (alles „ok“?).

```bash
S=/srv/backup/pi-base/<Datum>
```

### Daten eines Dienstes (Beispiel Sentinel)
```bash
crontab -l > ~/cron.vorher && crontab -r          # Dienste kurz anhalten (cron würde sie neu starten)
rsync -a $S/home/sentinel-data/ ~/sentinel-data/
crontab ~/cron.vorher
```

### Secrets
```bash
rsync -a $S/home/.config/homelab/ ~/.config/homelab/ && chmod 700 ~/.config/homelab && chmod 600 ~/.config/homelab/*.env
```

### Uptime Kuma
```bash
cd ~/pi-base && docker compose stop uptime-kuma
sudo rm -f kuma/kuma.db-wal kuma/kuma.db-shm      # alte WAL-Reste dürfen NICHT auf die zurückgespielte DB treffen
sudo cp $S/home/pi-base/kuma/kuma.db kuma/kuma.db
docker compose start uptime-kuma
```

### AdGuard
```bash
cd ~/pi-base && docker compose stop adguard
sudo cp $S/home/pi-base/adguard/conf/AdGuardHome.yaml adguard/conf/AdGuardHome.yaml && sudo chmod 600 adguard/conf/AdGuardHome.yaml
docker compose start adguard
```

### pi-base komplett neu (neue SSD/SD)
1. Raspberry Pi OS, Ordner `services/pi-base/` auf den Pi bringen und `sudo bash setup.sh` (Docker, Tailscale, /srv/backup).
2. **Vor** dem ersten Sync den Job-Stand zurückspielen, sonst laufen alle Einmal-Jobs erneut:
   `rsync -a $S/home/.homelab-state/ ~/.homelab-state/`
3. Deploy-Key neu (unten), `HOMELAB_REPO_URL` in `~/.config/homelab/homelab.env`, dann
   `git clone "$HOMELAB_REPO_URL" ~/homelab && bash ~/homelab/ops/sync/install.sh`.
4. Secrets, Dienstdaten, Kuma, AdGuard wie oben zurückspielen.
5. Private Schlüssel neu erzeugen (unten) und die öffentlichen Teile eintragen.

### pi-services: Daten zurückspielen
Der Backup-Schlüssel von pi-base darf auf pi-services nur lesen. Darum von einem Gerät mit SSH auf beide Pis
die Daten rüberschieben (`tar` über zwei SSH-Verbindungen), dann auf pi-services nach `~` kopieren.

### Private Schlüssel neu erzeugen
| Schlüssel | Befehl (auf dem Host) | öffentlichen Teil eintragen |
|---|---|---|
| `homelab_deploy` (beide Pis) | `ssh-keygen -t ed25519 -N "" -C homelab@$(hostname) -f ~/.ssh/homelab_deploy` | Git-Hoster → Deploy keys, **mit Schreibrecht** (Status-Branch) |
| `admin_pi_services` (pi-base) | `ssh-keygen -t ed25519 -N "" -C adminbot@pi-base -f ~/.ssh/admin_pi_services` | Inhalt von `.pub` nach `ops/admin/admin_key.pub` – `apply-pi-services.sh` trägt ihn als Forced Command ein |
| `backup_pi_services` (pi-base) | `ssh-keygen -t ed25519 -N "" -C backup@pi-base -f ~/.ssh/backup_pi_services` | nach `ops/backup/backup_key.pub` – `apply-pi-services.sh` trägt ihn mit `rrsync -ro` ein |

Alte Einträge in `authorized_keys` werden über den Kommentar (`adminbot@pi-base`, `backup@pi-base`) ersetzt.

## Befehle
```bash
python3 ~/homelab/ops/backup/bk.py status                           # eine Zeile: letzter Stand, Größe, OK/FEHLER
flock -n ~/backup-data/run.lock bash ~/homelab/ops/backup/run.sh    # Lauf von Hand
python3 ~/homelab/ops/backup/bk.py rotate /srv/backup/pi-base --dry # was würde gelöscht?
python3 ops/tools/minitest.py ops/backup/test_bk.py && bash ops/backup/test_run.sh   # Tests (im Repo)
```

## Offen: Kopie außer Haus
Alles liegt auf **einer** SSD an **einem** Ort (Defekt, Diebstahl, Wasser = alles weg). Idee, nicht umgesetzt:
wöchentlich den neuesten Stand mit `restic` client-seitig verschlüsselt zu einem externen Ziel schieben.
