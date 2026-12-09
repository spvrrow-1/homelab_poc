# Übungs-Lab auf pi-base

Privates Web-Security-Übungslab, nur für den Besitzer, nur über Tailscale. Ausschließlich fertige, öffentliche Trainings-Images:

| Dienst | Image | im Lab-Netz | RAM-Limit |
|---|---|---|---|
| OWASP Juice Shop | `bkimminich/juice-shop:v20.4.0` (arm64) | `http://juice-shop:3000` | 640 MB |
| DVWA | `ghcr.io/digininja/dvwa` (Digest fest, arm64) | `http://dvwa` | 256 MB |
| DVWA-Datenbank | `mariadb:11.4` (arm64) | `dvwa-db` | 256 MB |
| Zugangsbox | eigenes Image `lab-box:local` aus `kalilinux/kali-rolling` + openssh-server, nmap, curl, python3 | `lab-box` | 256 MB |

**Netze:** `lab` ist `internal` – kein Internet, kein LAN, keine veröffentlichten Ports. Nur die Box hängt
zusätzlich im Netz `ssh`, das ausschließlich Port **`<PI_BASE_TS_IP>`:2222** veröffentlicht (ohne Masquerade, also
kommt auch die Box nicht ins Internet). Box: nur Schlüssel-Login, kein Docker-Socket, keine Host-Mounts; Volumes
`lab_work` (Arbeitsordner `/root/work`) und `lab_ssh` (Schlüssel + Host-Key). DVWA-DB-Passwort: zufällig, nur in
`~/.config/homelab/lab.env`.

**Bedienung:** Security-Bot `/lab` (ohne Security-Bot: Admin-Bot) → ▶️ Start · ⏹ Stopp · 📊 Stand · 🔑 Zugang.
Auto-Stopp 3 h nach dem Start (cron alle 5 Min, Meldung ins Thema Security). Nach einem Pi-Neustart bleibt das Lab aus.
„Stand“ liest den Fortschritt aus der Juice-Shop-API `/api/Challenges` (gelöst x/y je Schwierigkeit).
Der Juice Shop setzt sich bei jedem Neustart zurück; sein Continue-Code wird deshalb gesichert und beim Start wieder eingespielt.

## Zugang einrichten

1. Schlüssel eintragen (auf pi-base): `bash ~/homelab/ops/tools/lab-addkey.sh` → Public Key einfügen
   (`--list` zeigt die eingetragenen).
2. **Handy (SSH-Client mit Port-Forwarding):** Host `<PI_BASE_TS_IP>`, Port `2222`, User `root`, eigener Schlüssel.
   Juice Shop im Handy-Browser: Local Forward `3000` → `juice-shop:3000`, dann `http://localhost:3000`.
3. **Laptop:** `~/.ssh/config`
   ```
   Host lab
     HostName <PI_BASE_TS_IP>
     Port 2222
     User root
     LocalForward 3000 juice-shop:3000
     LocalForward 4280 dvwa:80
   ```
   `ssh lab` → Browser `http://localhost:3000` (Juice Shop) und `http://localhost:4280` (DVWA). Burp o. Ä. auf dem
   Laptop sieht die Ziele so wie lokale Seiten.
4. **Laptop-Kali/Athena (VM):** gleiche `~/.ssh/config` in der VM. Im NAT-Modus geht die VM über das Tailscale des
   Laptops raus. Tools der VM direkt gegen Lab-Ziele: über die Box springen, z. B. `ssh -J lab root@<ziel>` für
   Ziele mit SSH oder `ssh -N lab` und dann `localhost:3000` / `localhost:4280`.
   Die Box erlaubt nur lokale Weiterleitungen (`-L`, `-J`), keine Remote-Weiterleitung, kein Agent-/X11-Forwarding.

DVWA: Login laut DVWA-Doku, dann einmal „Create / Reset Database“.

## Warum die TryHackMe-AttackBox das Lab nicht erreicht

Die AttackBox ist eine VM in TryHackMes Cloud und hängt nur im TryHackMe-Netz. Das Lab ist bewusst nur über das eigene
Tailnet erreichbar (Port nur an der Tailscale-IP von pi-base, Ziele ohne veröffentlichte Ports). Ein Weg von der AttackBox ins Tailnet
würde das Lab ins Internet öffnen – gibt es nicht. Fürs eigene Lab: Handy, Laptop oder Laptop-VM.

## Befehle (auf pi-base)

```
python3 ~/homelab/lab/labctl.py start | stop | stand | zugang
bash ~/homelab/lab/dc.sh ps | logs -f juice-shop
bash ~/homelab/ops/tools/lab-addkey.sh [--list]
```
Code: `labctl.py` (alle Logik inkl. Telegram-Texte/Knöpfe; der Admin-Bot ruft nur `menu()` / `callback()` auf),
`install.sh` (cron, Box-Image bauen bei Änderung), Tests `python3 ops/tools/minitest.py lab/test_lab.py`.
