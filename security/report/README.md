# Wöchentlicher Sicherheitsbericht (pi-base + pi-services)

Sonntags 18:00 ins Thema „Security“ (Fallback System), auf Abruf mit `/sicherheit` im Security-Bot (ohne dessen Token im Admin-Bot).
Absender: Security-Bot (`bot-security.env`), solange es den nicht gibt der Admin-Bot.

| Datei | Zweck |
|---|---|
| `scan.py` | Sammler je Pi, ohne sudo. `quick`: apt, Neustart, Ports (`ss`), SSH-Konfig + Fehlversuche (Journal), Docker-Risiken, Dateirechte, Tailscale Funnel, letzter Trivy-Stand. `full`: Trivy über alle laufenden Images (pi-base zusätzlich Repo: Abhängigkeiten, Dockerfiles, Secrets). |
| `report.py` | Bewertung (hoch/mittel/niedrig → 🔴/🟡/🟢), Top-3 mit Befehl, Lern-Happen (TryHackMe-Bezug), Telegram-Text + Rohdaten-JSON als Datei. `weekly`, `send <chat> [thread]`, `preview [--ai]`. |
| `ai.py` | Claude-Zusammenfassung (claude-sonnet-5-5, eigenes Budget 2 $/Monat in `~/secreport-data/ai.db`). Text wird geprüft (Ampel, Befehle und CVE-Nummern nur aus den Daten), sonst Bericht ohne KI. |
| `install.sh` | Trivy v0.76.2 arm64 (SHA256 gepinnt, Signatur geprüft) nach `~/secreport-data/bin`, cron. |

Ablauf: pi-services So 16:30 und pi-base So 16:45 `scan.py full` (nice 19, ionice idle, GOMAXPROCS=2,
pausiert ab 77 °C bis 70 °C). pi-base holt pi-services-Daten über den Forced Command `ops/admin/agent.sh secscan`
(nur lesend, ohne Argumente; Trivy läuft nie über SSH). Einmal je Pi mit sudo:
`sudo bash ~/homelab/ops/tools/secreport-setup.sh` (Journal lesbar, Paketlisten täglich).

**CrowdSec: bewusst nicht.** Beide Pis sind nur aus LAN/Tailscale erreichbar; CrowdSec lebt von
Internet-Angriffen und Community-Blocklisten, hier gäbe es praktisch keine Signale. Dafür ein weiterer
Dienst (~150 MB RAM, Updates) mit Lesezugriff auf alle Logs. Der Bericht wertet Fehlversuche selbst aus
und meldet öffentliche Quell-IPs und Tailscale Funnel als 🔴 – dann CrowdSec neu prüfen.
Echtzeit-Alarme baut `security/sentinel/`; der Bericht zeigt nur „Alarme diese Woche: n“ aus
`~/sentinel-data/sentinel.db` (Tabelle `alerts`, Spalte `ts`), falls vorhanden.
