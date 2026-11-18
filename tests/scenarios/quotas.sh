#!/bin/sh
# M1 场景 3:wall 超时 / memory OOM / cpu 带宽
fail() { echo "TEST-RESULT fail quotas: $1"; exit 1; }
out=$(agsh -c "agent spawn /agents/longrun quota_wall_ms=3000") || fail spawn-wall
echo "$out" | grep -q "spawned aid=1" || fail "spawn 输出: $out"
w=$(agsh -c "agent wait 1") || fail wait-wall
echo "$w"
echo "$w" | grep -q "reason=WallClockExceeded" || fail "wall 原因: $w"
out=$(agsh -c "agent spawn /agents/memhog quota_mem_bytes=16777216") || fail spawn-mem
echo "$out" | grep -q "spawned aid=2" || fail "spawn 输出: $out"
w=$(agsh -c "agent wait 2") || fail wait-mem
echo "$w"
echo "$w" | grep -q "reason=OomKilled" || fail "oom 原因: $w"
out=$(agsh -c "agent spawn /agents/spin quota_cpu_ms=50") || fail spawn-cpu
echo "$out" | grep -q "spawned aid=3" || fail "spawn 输出: $out"
sleep 1
test "$(cat /sys/fs/cgroup/agents/3/cpu.max)" = "5000 100000" || fail "cpu.max 内容: $(cat /sys/fs/cgroup/agents/3/cpu.max)"
awk '/^throttled_usec/ { if ($2 > 0) ok=1 } END { exit !ok }' /sys/fs/cgroup/agents/3/cpu.stat || fail "CPU 未被节流"
echo "TEST-RESULT pass quotas"
