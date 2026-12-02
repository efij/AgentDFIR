#!/usr/bin/env bash
# Offline incident demo on synthetic data (docs/walkthroughs/incident-demo.md):
#
#   detection alert -> AutoFreeze hold -> attribution and impact
#   -> proof capsule -> offline verification (Go and Python verifiers)
#
#   scripts/demo-incident.sh [workdir]
#
# Everything runs under a fresh HOME inside <workdir> (default: a new temp
# directory). Your own ~/.agentdfir, agent transcripts and keys are never
# read or written. Nothing is sent anywhere. Needs `agentdfir` on PATH (or
# AGENTDFIR=/path/to/agentdfir) and, for the independent verifier, python3.
set -euo pipefail

ADFIR="${AGENTDFIR:-agentdfir}"
command -v "$ADFIR" >/dev/null || { echo "agentdfir not found (set AGENTDFIR=/path/to/agentdfir)" >&2; exit 2; }
HERE="$(cd "$(dirname "$0")/.." && pwd)"
PYVERIFY="$HERE/tools/adfir-verify/adfir_verify.py"
WORK="${1:-$(mktemp -d "${TMPDIR:-/tmp}/adfir-demo.XXXXXX")}"
mkdir -p "$WORK"
cd "$WORK"
export HOME="$WORK/home" USERPROFILE="$WORK/home"
[ -e "$HOME" ] && { echo "$WORK/home already exists: pass an empty workdir" >&2; exit 2; }

step() { printf '\n==> %s\n' "$*"; }
# Exit 3 means "findings present" (analyze, report): expected here, not a failure.
run() { printf '$ agentdfir %s\n' "$*" >&2; local rc=0; "$ADFIR" "$@" || rc=$?; [ "$rc" -eq 0 ] || [ "$rc" -eq 3 ] || exit "$rc"; }

step "1. Synthetic incident: an agent drops a production database (simulate pocketos-wipe)"
"$ADFIR" simulate --scenario pocketos-wipe --out sim >/dev/null
TRANSCRIPT="$(find sim/.claude/projects -name '*.jsonl' | head -1)"
PROJECT="$(basename "$(dirname "$TRANSCRIPT")")"
mkdir -p "home/.claude/projects/$PROJECT"
: > edr-alerts.jsonl
echo "transcript: $TRANSCRIPT"

step "2. Monitor with AutoFreeze: record, tail an EDR alert log, freeze on HIGH"
echo '$ agentdfir monitor home/.claude/projects --record --tail edr-alerts.jsonl --freeze-on HIGH --freeze-pre 2m --freeze-post 2s ...'
"$ADFIR" monitor home/.claude/projects --record --no-mcp-config --tail edr-alerts.jsonl \
  --freeze-on HIGH --freeze-pre 2m --freeze-post 2s --freeze-budget 64MiB \
  --cycles 50 --interval 200ms --quiet > monitor.log 2>&1 &
MON=$!
sleep 2 # let the monitor open its sources: it reads appends, not what a file already holds
# The agent session happens (the simulated transcript is appended to the watched directory)...
cat "$TRANSCRIPT" > "home/.claude/projects/$PROJECT/$(basename "$TRANSCRIPT")"
# ...and another engine raises an alert about it. Its source log line is NOT shipped: a gap.
NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
printf '{"engine":"demo-edr","engine_version":"1.0","rule_id":"EDR-DB-DROP","rule_name":"Production database dropped from a developer workstation","severity":"high","time":"%s","host":"dev-laptop","raw_ref":"proc.log:17","raw":{"message":"psql -c DROP DATABASE production;"}}\n' "$NOW" >> edr-alerts.jsonl
wait "$MON"
grep -E 'FINDING|autofreeze|live (endpoint )?detection' monitor.log || true

step "3. The preserved incident"
run monitor freeze status
CASE="$(ls -d home/.agentdfir/incidents/inc-* | head -1)"
run verify "$CASE"

step "4. Attribution: who did what, and what is only a claim"
run analyze "$CASE" > analyze.log
sed -n '/finding(s):$/,$p' analyze.log
run report "$CASE" --format proof

step "5. Impact and gaps: verified effects, unknown scope, missing sources"
run report "$CASE" --format impact
run gaps "$CASE"

step "6. Proof capsule: the database-drop claim and the unproven EDR alert, redacted"
run export "$CASE" --proof-capsule --finding CLOUD_DATA_DESTRUCTION --finding EXTERNAL_ALERT --out capsule

step "7. Recipient: verify offline against an independently pinned key"
# The recipient gets the exporter's public key out of band, never from the capsule.
KEY="$(sed -n 2p home/.agentdfir/keys/seal.ed25519.pub | base64 -d | od -An -tx1 | tr -d ' \n')"
run verify capsule --pubkey "$KEY" --seal-pubkey "$KEY" --case "$CASE"
if command -v python3 >/dev/null; then
  printf '$ python3 tools/adfir-verify/adfir_verify.py --pubkey %s capsule\n' "$KEY"
  python3 -I "$PYVERIFY" --pubkey "$KEY" capsule
else
  echo "python3 not found: independent verifier skipped"
fi

step "Done. Work directory: $WORK"
