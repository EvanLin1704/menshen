#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/lib.sh"
export PATH="$HOME/.bun/bin:$PATH"
cd "$REPO"
login > /dev/null
routing=$(bun -e 'import {defaultRouting} from "./shared/src/index.ts"; console.log(JSON.stringify(defaultRouting))')
body=$(bun -e 'const r=JSON.parse(process.argv[1]); console.log(JSON.stringify({kind:"email",name:"T4.8 language probe",enabled:true,threshold:"low",digestHour:8,quietFrom:null,quietTo:null,routing:r,config:{host:"localhost",port:2,security:"starttls",username:null,from:"npc@example.test",recipients:{critical:["ops@example.test"],high:[],medium:[],low:[]}}}))' "$routing")
CH=$(api POST /notifications/channels "$body" | bun -e 'const r=await Bun.stdin.json(); if(!r.id){console.error(JSON.stringify(r)); process.exit(2)} console.log(r.id)')
echo "channel $CH"
payload() { bun -e 'import {Database} from "bun:sqlite"; const db=new Database("data/npc.sqlite",{readonly:true}); const r=db.query("SELECT id,payload,status,last_error FROM outbox WHERE channel_id=? ORDER BY id DESC LIMIT 1").get(Number(process.argv[1])); const p=JSON.parse(r.payload); console.log("outbox", r.id, r.status, "|", JSON.stringify(p.rendered ?? p).slice(0,400), "| err:", (r.last_error??"").slice(0,80))' "$CH"; }
echo "=== language zh-TW"; api GET /settings | bun -e 'const r=await Bun.stdin.json(); console.log(JSON.stringify(r.general ?? r.item?.general ?? r.settings?.general ?? r))'
api POST "/notifications/channels/$CH/test" '' | bun -e 'const r=await Bun.stdin.json(); console.log("test ok:", r.ok, (r.error??"").slice(0,80))'
payload
echo "=== switch to en"; api PATCH /settings '{"general":{"language":"en"}}' | bun -e 'const r=await Bun.stdin.json(); console.log(JSON.stringify(r.general ?? r.item?.general ?? r.settings?.general ?? r))'
api POST "/notifications/channels/$CH/test" '' | bun -e 'const r=await Bun.stdin.json(); console.log("test ok:", r.ok)'
payload
echo "=== back to zh-TW"; api PATCH /settings '{"general":{"language":"zh-TW"}}' | bun -e 'const r=await Bun.stdin.json(); console.log(JSON.stringify(r.general ?? r.item?.general ?? r.settings?.general ?? r))'
api DELETE "/notifications/channels/$CH" > /dev/null && echo "probe channel deleted"
