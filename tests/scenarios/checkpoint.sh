#!/bin/sh
# M2 场景:agent_checkpoint 落盘(spec §9:OS 不解释内容)
# 时序:ckpt 每 1s 一 tick(首个 tick 即刻),宿主 sleep 1.5 时 ckpt 内部时刻 ≈1.45s,
# 落在 (1.0, 2.0) 写盘窗口中心 → 稳定读到 tick=2(sleep 2 会压在 n=2→3 边界,抖动即翻车)
fail() { echo "TEST-RESULT fail checkpoint: $1"; exit 1; }
out=$(agsh -c "agent spawn /agents/ckpt") || fail spawn
echo "$out" | grep -q "spawned aid=1" || fail "spawn: $out"
sleep 1.5
c=$(cat /var/lib/rongos/agents/1/checkpoint) || fail "checkpoint 读取"
echo "$c"
echo "$c" | grep -q "ckpt aid=1 tick=2" || fail "checkpoint 内容: $c"
agsh -c "agent kill 1" > /dev/null || fail kill
agsh -c "agent wait 1" > /dev/null || fail wait
test -f /var/lib/rongos/agents/1/checkpoint || fail "wait 后 checkpoint 应保留(M3 深恢复)"
echo "TEST-RESULT pass checkpoint"
