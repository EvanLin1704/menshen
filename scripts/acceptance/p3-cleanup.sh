#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"
set +e
export PATH="$HOME/.bun/bin:$PATH"
cd "$REPO"
login
CH=$(cat "$LOGS/t36-channel-id" 2>/dev/null || echo 2)
api DELETE "/notifications/channels/$CH" > /dev/null && pass "dummy channel $CH deleted"
api PATCH /settings '{"updates":{"hubHour":4}}' | bun -e 'const s=await Bun.stdin.json(); console.log("hubHour:", s.item.updates.hubHour)'
api GET /notifications/status | cut -c1-200; echo
