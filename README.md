<!-- TODO Luca: rewrite 2-3 sentences in your own words before publishing. Decide whether to mention AI coding assistance. -->
# homelab

Two Raspberry Pis that configure themselves from Git, reachable only over Tailscale, with intrusion alerts, a CVE radar and a throwaway hacking lab.

## Why

I run two Raspberry Pi 4 boxes at home and reach them from my phone and laptop. I wanted to know within a minute when something changes that I did not do: a new device in the tailnet, an SSH login, a new open port, a container nobody declared. Wazuh or an ELK stack is too heavy for a Pi 4 with 4 GB of RAM, so I wrote small checks in plain Python that run from cron. I also wanted a place to practice web attacks that cannot leak into my network or the internet.

## What it does

- **Pull-based config:** every 5 minutes each Pi pulls `main`, applies its own part and pushes a status report to a branch `status-<hostname>`. One-off maintenance jobs go into `jobs/<hostname>/` and run exactly once.
- **Sentinel:** checks every minute for new tailnet devices, ACL and setting changes (Tailscale API, read-only OAuth), SSH logins and brute force, sudo, new users, changed `authorized_keys`, `sshd_config`, PAM and cron files, new ports and new or privileged containers. Alerts go to Telegram with a "that was me" button.
- **Honeypot ports:** fake SSH, HTTP admin, RDP and VNC listeners on the Tailscale IP. Any connection is an alert.
- **CVE radar:** twice a day it matches CISA KEV, BSI/CERT-Bund, NVD and GitHub advisories against the packages, kernel and Docker images on both Pis.
- **Weekly security report:** open updates, listening ports, SSH config, Docker risks, file permissions and a Trivy scan (pinned version and SHA256).
- **Hacking lab:** OWASP Juice Shop, DVWA and a Kali-based SSH jump box in an internal Docker network. It stops itself after 3 hours.
- **Remote admin:** a Telegram bot with `/status`, `/actions` (restart a service, logs, reboot, always with a confirm button) and `/live` (metrics refreshed every 10 s). Everything goes through one whitelisted script.
- **Ops basics:** AdGuard Home as DNS for the tailnet only, Uptime Kuma, nightly hard-linked backups with SQLite integrity checks.

## How it works

Python standard library and Bash only, plus Docker Compose for AdGuard Home, Uptime Kuma and the lab. State lives in SQLite. `pi-base` runs the services, the bots and the backup target. `pi-services` runs the same host checks and is reached by `pi-base` only through SSH keys with a forced command.

```mermaid
flowchart LR
  phone[Phone and laptop] -->|Tailscale| base
  subgraph base[pi-base]
    S1[Sentinel + honeypot ports]
    R[CVE radar + weekly report]
    B[Admin bot + security bot]
    L[Lab: Juice Shop, DVWA, jump box]
    D[AdGuard Home, Uptime Kuma, backup target]
  end
  subgraph svc[pi-services]
    S2[Sentinel host checks]
    A[agent.sh as forced command]
  end
  base -->|SSH forced command, rrsync read-only| svc
  git[(Git repo)] -->|pull main every 5 min| base
  git -->|pull main every 5 min| svc
  base -->|push status branch| git
  svc -->|push status branch| git
  S1 -->|alerts| tg[Telegram: Security and System topics]
  S2 -->|alerts| tg
  R -->|hits| tg
  B <-->|commands| tg
```

| Folder | Content |
|---|---|
| `ops/sync/` | pull, apply per host, status branches |
| `ops/admin/` | admin bot and the whitelisted `agent.sh` |
| `ops/backup/`, `docs/backup.md` | nightly backup, rotation, restore notes |
| `security/sentinel/`, `security/radar/`, `security/report/` | alerts, CVE radar with security bot, weekly report |
| `services/pi-base/` | Compose file for AdGuard Home and Uptime Kuma, setup script, watchdog |
| `lab/` | practice lab |

Code comments, module notes and bot messages are in German.

## Security

- No port forwarding. AdGuard, the honeypot ports and the lab SSH port bind to the Tailscale IP. Threat model, limits and open points: [docs/SECURITY.md](docs/SECURITY.md).
- Secrets live only in `~/.config/homelab/*.env` (mode 600) on each Pi. `ops/tools/setsecret.sh` tests every value before saving it. Template: `.env.example`. The backup never copies private SSH keys.
- The bots answer one Telegram user ID only. Remote commands from `pi-base` to `pi-services` run through `agent.sh` as an SSH forced command with a fixed command list and input checks.
- The Tailscale OAuth client is read-only. `setsecret.sh` rejects clients that report write scopes.
- Known limits: root on a Pi can switch Sentinel off. Whoever can push to `main` runs code on both Pis within 5 minutes. A silent failure of `pi-base` itself goes unnoticed.

## Run it locally

There is no demo mode. The tests use sample data (fake `ss`, journal, Tailscale, AdGuard and advisory feed output) and run on any Linux machine with Python 3:

```bash
git clone <repo-url> homelab && cd homelab
for t in $(find . -name 'test_*.py'); do python3 ops/tools/minitest.py "$t"; done   # or: python3 -m pytest
bash services/pi-base/test_watchdog.sh && bash ops/tools/test_restart.sh
bash ops/backup/test_run.sh    # needs rsync
```

On real Pis: name them `pi-base` and `pi-services` (the sync picks scripts by hostname), fill `~/.config/homelab/homelab.env` from `.env.example`, add a deploy key, then run `bash ops/sync/install.sh` once per Pi.

## Status

Proof of concept, extracted from my private setup. Hostnames, IPs and chat IDs are placeholders. Left out compared to the internal version: the app containers on the second Pi and several personal bots. About 260 unit tests pass. Next I would bind Uptime Kuma to the Tailscale IP, pin the Kali base image by digest and add an encrypted off-site copy of the backups.

## License

MIT, see [LICENSE](LICENSE).
