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
# M3b polish:wall 定时器打 DEEP 条目(10f9638 resume 重挂的正向样本在 M3a 缺失;
# 此处验 spawn 侧 wall 线程对 DEEP 直杀——DEEP 后到期仍须终止,code=none 为直杀签名)
out=$(agsh -c "agent spawn /agents/counter quota_wall_ms=2000")
echo "$out" | grep -q "spawned aid=4" || fail "spawn-wall-deep: $out"
sleep 1
agsh -c "agent suspend 4 deep" > /dev/null || fail "suspend deep 4"
i=$(agsh -c "agent info 4")
echo "$i" | grep -q "state=SUSPENDED deep=1" || fail "深档 4: $i"
w=$(agsh -c "agent wait 4"); echo "$w"
echo "$w" | grep -q "reason=WallClockExceeded" || fail "DEEP wall 直杀: $w"
echo "$w" | grep -q "code=none" || fail "DEEP 直杀无退出码: $w"
echo "TEST-RESULT pass quotas"
