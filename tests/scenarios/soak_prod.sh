#!/usr/bin/env bash
# tests/scenarios/soak_prod.sh — 生产运行时并发压测与零泄漏验收(运行在标准 Linux 宿主 / OrbStack VM)
set -euo pipefail

ECHO_BUNDLE="${ECHO_BUNDLE:-/opt/rongos/agents/echo}"
LLM_BUNDLE="${LLM_BUNDLE:-/opt/rongos/agents/llm-demo}"
ECHO_N="${ECHO_N:-30}"
LLM_N="${LLM_N:-10}"

echo "=== 1. CONCURRENT SPAWN/WAIT STRESS ($ECHO_N parallel echo) ==="
AIDS=()
for i in $(seq 1 "$ECHO_N"); do
  OUT=$(agsh -c "agent spawn $ECHO_BUNDLE -- soak-$i")
  AID=$(echo "$OUT" | sed -n "s/spawned aid=\([0-9]*\).*/\1/p")
  AIDS+=("$AID")
done
for aid in "${AIDS[@]}"; do
  agsh -c "agent wait $aid" >/dev/null
done
echo "PASS: $ECHO_N/$ECHO_N echo agents spawned & reaped"

echo "=== 2. CONCURRENT GATEWAY LLM STRESS ($LLM_N parallel llm-demo) ==="
BEFORE_CALLS=$(curl -sf http://127.0.0.1:9109/metrics | awk '/^rongos_gateway_llm_calls_total /{print $2}')
BEFORE_DENIED=$(curl -sf http://127.0.0.1:9109/metrics | awk '/^rongos_gateway_auth_denied_total /{print $2}')
LLM_AIDS=()
for i in $(seq 1 "$LLM_N"); do
  OUT=$(agsh -c "agent spawn $LLM_BUNDLE quota_tokens=200 -- parallel-$i")
  AID=$(echo "$OUT" | sed -n "s/spawned aid=\([0-9]*\).*/\1/p")
  LLM_AIDS+=("$AID")
done
for aid in "${LLM_AIDS[@]}"; do
  agsh -c "agent wait $aid" >/dev/null
done
AFTER_CALLS=$(curl -sf http://127.0.0.1:9109/metrics | awk '/^rongos_gateway_llm_calls_total /{print $2}')
AFTER_DENIED=$(curl -sf http://127.0.0.1:9109/metrics | awk '/^rongos_gateway_auth_denied_total /{print $2}')
DELTA_CALLS=$((AFTER_CALLS - BEFORE_CALLS))
DELTA_DENIED=$((AFTER_DENIED - BEFORE_DENIED))
echo "llm_calls_delta=$DELTA_CALLS auth_denied_delta=$DELTA_DENIED"
[ "$DELTA_CALLS" -eq "$LLM_N" ] || { echo "FAIL: expected $LLM_N llm calls, got $DELTA_CALLS" >&2; exit 1; }
[ "$DELTA_DENIED" -eq 0 ] || { echo "FAIL: unexpected auth denials: $DELTA_DENIED" >&2; exit 1; }
echo "PASS: $LLM_N/$LLM_N parallel llm-demo succeeded with 0 false auth denials"

echo "=== 3. ZERO LEAK CHECK ==="
LIVE_AGENTS=$(agsh -c "agent ls" | wc -l)
CGROUP_DIRS=$(find /sys/fs/cgroup/agents -mindepth 1 -maxdepth 1 -type d | wc -l)
echo "live_agents=$LIVE_AGENTS leftover_cgroups=$CGROUP_DIRS"
[ "$LIVE_AGENTS" -eq 0 ] || { echo "FAIL: leaked agents=$LIVE_AGENTS" >&2; exit 1; }
[ "$CGROUP_DIRS" -eq 0 ] || { echo "FAIL: leaked cgroups=$CGROUP_DIRS" >&2; exit 1; }
echo "PASS: zero agent & cgroup leaks"
