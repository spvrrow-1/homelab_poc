#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Host-Schlüssel einmalig im Volume erzeugen (bleibt bei Rebuild gleich -> keine Warnung in Termius).
set -eu
S=/srv/ssh
mkdir -p "$S/hostkeys"
[ -f "$S/hostkeys/ssh_host_ed25519_key" ] || ssh-keygen -q -t ed25519 -N "" -C lab-box -f "$S/hostkeys/ssh_host_ed25519_key"
touch "$S/authorized_keys"
chown -R root:root "$S"
chmod 755 /srv; chmod 700 "$S" "$S/hostkeys"; chmod 600 "$S/authorized_keys" "$S/hostkeys/ssh_host_ed25519_key"
exec /usr/sbin/sshd -D -e
