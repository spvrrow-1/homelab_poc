#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Test: zweiter Aufruf ohne Änderung darf nicht neu starten.
set -e
export HOME=$(mktemp -d); mkdir -p $HOME/homelab/lib; touch $HOME/homelab/lib/hl.py
f=$HOME/x.py; echo a > $f
o1=$(bash "$(dirname "$0")/restart-if-changed.sh" t "nomatch-xyz" $f)
o2=$(bash "$(dirname "$0")/restart-if-changed.sh" t "nomatch-xyz" $f)
echo b > $f
o3=$(bash "$(dirname "$0")/restart-if-changed.sh" t "nomatch-xyz" $f)
[[ $o1 == *"neu gestartet"* && $o2 == *"unverändert"* && $o3 == *"neu gestartet"* ]] && echo PASS || { echo FAIL; exit 1; }
