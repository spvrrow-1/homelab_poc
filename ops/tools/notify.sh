#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
# Kurze Systemmeldung an den Besitzer, z. B. „🔄 pi-base: Update (~1 Min)“.
#   notify.sh "<text>"
# Absender: Admin-Bot (~/.config/homelab/bot-admin.env), Ziel: Thema System der Homelab-Gruppe
# (telegram-group.env), sonst Privatchat (TELEGRAM_CHAT_ID in telegram.env). Token wird nie ausgegeben.
set -uo pipefail
text="$1"
C=~/.config/homelab
val() { grep -m1 "^$1=" "$2" 2>/dev/null | cut -d= -f2- | tr -d '"'; }
tok=$(val TOKEN $C/bot-admin.env)
chat=$(val TELEGRAM_CHAT_ID $C/telegram.env)
thread=""
if [ -n "$tok" ] && [ -f $C/telegram-group.env ]; then
  g=$(val GROUP_ID $C/telegram-group.env); t=$(val TOPIC_SYSTEM $C/telegram-group.env)
  [ -n "$g" ] && [ -n "$t" ] && { chat=$g; thread=$t; }
fi
[ -n "$tok" ] && [ -n "$chat" ] || { echo "notify: kein Token/Chat"; exit 0; }
curl -s -m 15 -o /dev/null "https://api.telegram.org/bot${tok}/sendMessage" \
  --data-urlencode "chat_id=${chat}" ${thread:+--data-urlencode "message_thread_id=${thread}"} \
  --data-urlencode "text=${text}" --data-urlencode "disable_notification=true" || true
