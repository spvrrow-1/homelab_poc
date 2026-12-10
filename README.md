# homelab

Two Raspberry Pis that configure themselves from Git, reachable only over Tailscale, with intrusion alerts, a CVE radar and a throwaway hacking lab.

## Why

I run two Raspberry Pi 4 boxes at home and reach them from my phone and laptop. I wanted to know within a minute when something changes that I did not do: a new device in the tailnet, an SSH login, a new open port, a container nobody declared. Wazuh or an ELK stack is too heavy for a Pi 4 with 4 GB of RAM, so I wrote small checks in plain Python that run from cron. I also wanted a place to practice web attacks that cannot leak into my network or the internet.

## What it does

- **Pull-based config:** every 5 minutes each Pi pulls `main`, checks the commit signature against a pinned key, applies its own part and pushes a status report to a branch `status-<hostname>`. One-off maintenance jobs go into `jobs/<hostname>/` and run exactly once.
- **Sentinel:** checks every minute for new tailnet devices, ACL and setting changes (Tailscale API, read-only OAuth), SSH logins and brute force, sudo, new users, changed `authorized_keys`, `sshd_config`, PAM and cron files, new ports and new or privileged containers. Alerts go to Telegram with a "that was me" button.
- **Honeypot ports:** fake SSH, HTTP admin, RDP and VNC listeners on the Tailscale IP. Any connection is an alert.
- **CVE radar:** twice a day it matches CISA KEV, BSI/CERT-Bund, NVD and GitHub advisories against the packages, kernel and Docker images on both Pis.
- **Weekly security report:** open updates, listening ports, SSH config, Docker risks, file permissions and a Trivy scan (pinned version and SHA256).
- **Hacking lab:** OWASP Juice Shop, DVWA and a Kali-based SSH jump box in an internal Docker network, it'll stop itself after 3 hours of runtime.
- **Remote admin:** a Telegram bot with `/status`, `/actions` (restart a service, logs, reboot, always with a confirm button) and `/live` (metrics refreshed every 10 s). Everything goes through one whitelisted script.
- **Dead man's switch:** each Pi pings healthchecks.io every 5 minutes, but only while sync, Docker, disk and (on `pi-base`) Sentinel are healthy. If the pings stop, healthchecks.io raises the alert from outside.
- **Ops basics:** AdGuard Home as DNS for the tailnet only, Uptime Kuma behind a small TCP proxy on the Tailscale IP, nightly hard-linked backups with SQLite integrity checks, a weekly restic copy to Backblaze B2 (encrypted on the Pi) and a quarterly restore test.

## How it works

Python standard library and Bash only, plus Docker Compose for AdGuard Home, Uptime Kuma and the lab. State lives in SQLite. `pi-base` runs the services, the bots and the backup target. `pi-services` runs the same host checks and is reached by `pi-base` only through SSH keys with a forced command.

```mermaid
flowchart TB
  user["Phone / laptop"] -->|Tailscale| base
  subgraph base["pi-base"]
    S1["Sentinel"]
    R["CVE radar"]
    B["Admin bot"]
    L["Practice lab"]
    D["AdGuard"]
    K["Uptime Kuma"]
  end
  subgraph svc["pi-services"]
    S2["Sentinel"]
    A["agent.sh"]
  end
  base -->|SSH| svc
  git[("Git repo")] -->|pull| base
  git -->|pull| svc
  base --> tg["Telegram"]
  svc --> tg
```

| Folder | Content |
|---|---|
| `ops/sync/` | pull, signature check, apply per host, status branches |
| `ops/admin/` | admin bot and the whitelisted `agent.sh` |
| `ops/backup/`, `docs/backup.md` | nightly backup, rotation, off-site copy to B2, restore notes |
| `ops/healthcheck/` | dead man's switch (healthchecks.io) |
| `security/sentinel/`, `security/radar/`, `security/report/` | alerts, CVE radar with security bot, weekly report |
| `services/pi-base/` | Compose file for AdGuard Home, Uptime Kuma and its Tailscale-only proxy, setup script, watchdog |
| `lab/` | practice lab |

Code comments, module notes and bot messages are in German.

## Security

- No port forwarding. AdGuard, Uptime Kuma (through `tsproxy`), the honeypot ports and the lab SSH port bind to the Tailscale IP. Threat model, limits and open points: [docs/SECURITY.md](docs/SECURITY.md).
- Secrets live only in `~/.config/homelab/*.env` (mode 600) on each Pi. `ops/tools/setsecret.sh` tests every value before saving it. Template: `.env.example`. The backup never copies private SSH keys.
- The bots answer one Telegram user ID only. Remote commands from `pi-base` to `pi-services` run through `agent.sh` as an SSH forced command with a fixed command list and input checks.
- The Tailscale OAuth client is read-only. `setsecret.sh` rejects clients that report write scopes.
- Each Pi checks the signature of a new `main` commit before applying it (`ops/sync/verify-main.sh`, default pin: GitHub's web-flow key). In `warn` mode (default) an unsigned commit is applied and reported; after `echo enforce > ~/.homelab-state/verify-mode` it is not applied.
- Known limits: root on a Pi can switch Sentinel off. Whoever controls the GitHub account or a pinned signing key can still ship code to both Pis.

## Run it locally

There is no demo mode. The tests use sample data (fake `ss`, journal, Tailscale, AdGuard, B2 and advisory feed output, fake `restic`, `curl` and `docker`) and run on any Linux machine with Python 3. Tests that need `node` or `gpg` are skipped without them:

```bash
git clone <repo-url> homelab && cd homelab
for t in $(find . -name 'test_*.py'); do python3 ops/tools/minitest.py "$t"; done   # or: python3 -m pytest
bash services/pi-base/test_watchdog.sh && bash ops/tools/test_restart.sh
bash ops/backup/test_run.sh    # needs rsync
bash ops/backup/test_offsite.sh && bash ops/tools/test_setsecret_offsite.sh && bash ops/healthcheck/test_hc.sh
bash ops/sync/test_verify.sh   # needs gpg
```

On real Pis: name them `pi-base` and `pi-services` (the sync picks scripts by hostname), fill `~/.config/homelab/homelab.env` from `.env.example`, add a deploy key, then run `bash ops/sync/install.sh` once per Pi. Optional: `bash ops/tools/setsecret.sh hc` on each Pi for the dead man's switch, `setsecret.sh b2` and `setsecret.sh restic` on `pi-base` for the off-site copy.

## Status

Proof of concept, extracted from my private setup. Hostnames, IPs and chat IDs are placeholders. Left out compared to the internal version: the app containers on the second Pi and several personal bots. About 1200 unit tests pass, most of them parametrized, plus shell tests for sync, backup and the dead man's switch. Uptime Kuma is now reachable over Tailscale only and the backups have an encrypted off-site copy. Next I would pin the Kali base image by digest and make `enforce` the default for the signature check.

## License

MIT, see [LICENSE](LICENSE).
