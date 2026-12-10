# Security notes

Short threat model for this homelab. Everything below refers to code in this repo; where the code does not prove a
point, it is listed under "Open questions".

## What is worth protecting

- Two Raspberry Pis (`pi-base`, `pi-services`) and the services on them: AdGuard Home (DNS for my tailnet), Uptime Kuma,
  the bots, the backups in `/srv/backup` on `pi-base` and their encrypted copy in Backblaze B2.
- Secrets in `~/.config/homelab/*.env`: Telegram bot tokens, a read-only Tailscale OAuth client, the AdGuard login,
  an optional Anthropic API key, a B2 application key limited to one bucket, the restic repository password and one
  healthchecks.io ping URL per Pi.
- The tailnet itself: a new device in it gets the same network reach as my own devices.

## What the setup protects against

| Threat | Control | Where |
|---|---|---|
| Services reachable from the internet or the LAN | No port forwarding. Honeypot ports and the lab SSH port bind to the Tailscale IP only. Uptime Kuma publishes no port; a small TCP proxy (`tsproxy`) publishes `3001` on the Tailscale IP only, and `ipbind-ensure.sh` starts it once the IP exists after boot. Compose refuses to start the proxy without `PI_BASE_TS_IP` instead of binding to all interfaces. AdGuard is meant to bind to the Tailscale IP too (set in its setup wizard). The weekly report flags Tailscale Funnel and services on public addresses. | `security/sentinel/honeypot.py`, `services/pi-base/docker-compose.yml`, `ops/tools/tsproxy.js`, `ops/tools/ipbind-ensure.sh`, `lab/docker-compose.yml`, `security/report/scan.py` |
| Unknown device or user in the tailnet, ACL or setting change | Sentinel compares `tailscale status` every minute and the Tailscale API (devices, users, ACL, settings, audit log) every 5 minutes. The OAuth client is read-only; `setsecret.sh` refuses clients that report write scopes. | `security/sentinel/tswatch.py`, `ops/tools/setsecret.sh` |
| SSH brute force or an unexpected login | Journal check every minute: successful SSH logins with source and device name, 5 or more failures from one source in 10 minutes, `sudo`, `su`, console logins. | `security/sentinel/hostwatch.py` |
| Persistence after a break-in | New users with a login shell or uid 0, new members of sudo/adm/docker, new or changed `authorized_keys` entries (also a key that loses its forced command), hashes of `sshd_config`, PAM, `ld.so.preload`, cron files, shell profiles, new systemd units, crontab lines that do not call repo code, known reverse-shell patterns in cron. | `security/sentinel/hostwatch.py` |
| A container or port nobody declared | New listening TCP ports (seen in two runs in a row), new containers that do not come from a Compose file in the repo, containers with `privileged`, `docker.sock`, `pid=host`, `SYS_ADMIN` or a mount of `/`. | `security/sentinel/hostwatch.py` |
| Lateral movement inside the tailnet | Honeypot ports, see below. | `security/sentinel/honeypot.py` |
| Malware calling home from a device that uses AdGuard | AdGuard query log: blocked malware/phishing/C2 domains are a warning, not blocked ones an alarm; DNS clients that are not known tailnet devices are reported. | `security/sentinel/adguard.py` |
| Known vulnerabilities in installed software | CVE radar twice a day (CISA KEV, BSI/CERT-Bund WID, NVD, GitHub advisories) against packages, kernel and Docker images of both Pis; weekly Trivy scan with a pinned Trivy version and SHA256. | `security/radar/radar.py`, `security/report/` |
| Misuse of the remote admin path | Bots answer one Telegram user ID only. Restart, reboot and power-off need a confirm button. `pi-base` reaches `pi-services` only through `ops/admin/agent.sh` as an SSH forced command with a fixed command list and regex checks on every argument. sudoers allows the bot user only `reboot` and `poweroff`. | `lib/hl.py`, `ops/admin/`, `ops/tools/power-sudoers.sh` |
| Backups as an attack path | `pi-base` pulls backups from `pi-services` with a key that is limited to `rrsync -ro` on one folder. Backup folders are mode 700. Private SSH keys are never copied into a backup. | `ops/backup/`, `ops/sync/apply-pi-services.sh` |
| Unwanted code on `main` | Before a Pi applies a new `main` commit or runs new jobs, `verify-main.sh` checks the commit signature against pinned fingerprints (default: GitHub's web-flow key, which signs merges made in the web UI; own keys via `VERIFY_PINS`). Mode `warn` (default) applies and alerts once per commit; mode `enforce` keeps the old state and runs no jobs. If the check itself fails (no gpg, key not importable), the Pi applies and alerts, so a broken check cannot stop updates. | `ops/sync/homelab-sync.sh`, `ops/sync/verify-main.sh` |
| A Pi failing silently (power, SD/SSD, crash, no network) | Dead man's switch: each Pi pings its own healthchecks.io check every 5 minutes, but only while its core checks pass (sync fetched `main` in the last 15 minutes, Docker answers, `/` below 95 %, on `pi-base` also Sentinel ran in the last 10 minutes). Missing pings raise an alert from healthchecks.io, outside the homelab. After 15 minutes of failed checks the Pi also sends `/fail` with the reason. The ping URL never appears on a command line or in a log. | `ops/healthcheck/hc.sh` |
| Losing the backup SSD (defect, theft, water) | Weekly encrypted copy of the newest local backups to Backblaze B2 with restic (client-side encryption, retention 7/8/12, `check` on 5 % of the data), quarterly restore test against the local originals. `setsecret.sh b2` only accepts a key limited to one private bucket with read, write and delete rights. restic output is scrubbed of key and password before it reaches a log or Telegram. | `ops/backup/offsite.sh`, `ops/backup/offsite-restore-test.sh`, `ops/backup/offsite.py`, `ops/tools/setsecret-offsite.sh` |
| Secrets in Git | Secrets live only in `~/.config/homelab`; `.gitignore` blocks `.env` files and keys; gitleaks runs clean on this repo. | `.gitignore`, `.env.example` |

Alerts are deduplicated (same alert at most once per 30 minutes). "That was me" silences a source for 24 hours.
Intrusion alerts (🚨) are never muted; warnings (⚠️) can be muted for 1 hour.

## What it does not protect against

- **Root on a Pi.** An attacker with root can stop Sentinel or edit its database. The dead man's switch then only
  helps if the attacker also breaks the core checks; root can keep the pings going.
- **Whoever can sign for `main`.** In `enforce` mode a stolen deploy key can push but its commits are not applied.
  Whoever controls the GitHub account (and can merge in the web UI) or a pinned signing key can still ship code to
  both Pis. In the default `warn` mode an unsigned push still runs; it only raises an alert.
- **A taken-over Telegram account.** The owner check is the user ID; there is no second factor for bot actions.
- **Hosts in the home LAN.** The design assumes a friendly LAN. SSH is reachable from the LAN.
- **Phones and laptops themselves.** Nothing runs on them. Malware that does not use AdGuard for DNS stays invisible.
- **Short-lived changes.** Checks run once per minute; a container or port that exists for a few seconds can be missed.

## Data that leaves the Pis

- Alerts and reports go through Telegram (hostnames, tailnet IPs, user names, domains).
- With `ai.env` set, the CVE radar sends advisory text plus product names and versions, and the weekly report sends its
  findings (hosts, packages, counts, fix commands) to the Anthropic API. Both have a monthly budget and work without a key.
- The off-site backup sends restic snapshots to Backblaze B2. Content and file names are encrypted on the Pi; B2 sees
  sizes and upload times. healthchecks.io receives a ping per Pi every 5 minutes with the hostname, and on failure the
  names of the failing checks.
- The status branches contain uptime, disk and memory, `docker ps` names, apply logs and job output. They are pushed to
  the same remote as the code, so the live setup belongs in a **private** repo.

## Why Tailscale instead of open ports

Nothing is exposed to the internet, so there is no public attack surface to scan or brute force. Every device has to
join the tailnet with its own key, and the tailnet is watched by Sentinel (new devices, ACL changes, audit log).
`services/pi-base/setup.sh` starts Tailscale with `--ssh=false`, so SSH stays normal OpenSSH with keys and shows up in
the journal checks. The lab notes explain the trade-off: a cloud attack box (TryHackMe) cannot reach the lab, and
opening a path for it would open the lab to the internet.

## How the honeypot ports work

`honeypot.py` runs on `pi-base` and listens only on the Tailscale IP (`PI_BASE_TS_IP`; without it the process exits
instead of binding to all interfaces). Ports: 2223 (fake OpenSSH banner), 8081 (HTTP 401 with a "Router Admin" Basic
Auth realm), 3389 (RDP, no banner) and 5900 (VNC `RFB 003.008`). Nothing legitimate uses them, so every connection is
an alert with source IP, device name and the first printable bytes the client sent, then the connection is closed.
One alert per source per 30 minutes. Ports below 1024 are left out because the process runs without root. Sentinel
excludes these ports from its "new open port" check. cron restarts the listener every minute if it died (`flock`).

## How the lab is isolated

From `lab/docker-compose.yml`, `lab/box/` and `lab/labctl.py`:

- Juice Shop, DVWA and its MariaDB sit in the network `lab` with `internal: true`: no internet, no LAN, no published ports.
- Only the jump box is also in a second network `ssh` with IP masquerading switched off, and only its port 22 is
  published, as `<Tailscale IP>:2222`.
- The box allows public key login only, local port forwarding only (`-L`, `-J`), no agent or X11 forwarding, no tunnels.
  It has no Docker socket and no host mounts, only two named volumes.
- All lab containers run with `no-new-privileges`, memory limits and `restart: "no"`, so the lab stays off after a reboot.
- `labctl.py autostop` (cron every 5 minutes) stops the lab 3 hours after the start.
- Images are pinned: Juice Shop by tag, DVWA by digest, MariaDB by tag. The DVWA database password is random and stays
  in `~/.config/homelab/lab.env`.
- The CVE radar and the weekly report skip the lab on purpose; it is meant to be vulnerable.

## Open questions

- The Kali base image of the jump box (`kalilinux/kali-rolling`) is not pinned by digest.
- The lab shares a kernel and a Docker daemon with AdGuard, Uptime Kuma and the secrets on `pi-base`. There is no
  user-namespace remapping or custom seccomp/AppArmor profile in the code. A container escape from Juice Shop or DVWA
  would land on the host.
- AdGuard runs with `network_mode: host`; that it only listens on the Tailscale IP depends on its own config, not on
  code in this repo.
- Router configuration (no port forwards, UPnP off) and the Tailscale ACL file are not in the repo.
- Whether `main` has branch protection against pushes with the deploy key is not visible from the code. The
  signature check in `enforce` mode covers the same risk on the Pis; `warn` is the default.
- The dead man's switch and the off-site copy stay inactive until `setsecret.sh hc`, `b2` and `restic` have run.
  Alert channels in healthchecks.io and the B2 lifecycle rule are set by hand; `setsecret.sh b2` warns when the
  lifecycle rule is missing.
