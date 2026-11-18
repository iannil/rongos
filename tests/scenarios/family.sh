#!/bin/sh
# M2 场景:父子 spawn + 继承 min + tree 级联 + 孤儿挂靠 + 僵尸兜底回收
fail() { echo "TEST-RESULT fail family: $1"; exit 1; }
out=$(agsh -c "agent spawn /agents/counter quota_cpu_ms=500") || fail spawn-parent
echo "$out" | grep -q "spawned aid=1" || fail "父 spawn: $out"
sleep 1
out=$(agsh -c "agent spawn /agents/counter parent=1 inherit=true") || fail spawn-child
echo "$out" | grep -q "spawned aid=2" || fail "子 spawn: $out"
i=$(agsh -c "agent info 2"); echo "$i"
echo "$i" | grep -q "parent=1" || fail "子 parent: $i"
echo "$i" | grep -q "cpu_ms=500" || fail "继承 min(500,默认1000) 应=500: $i"
agsh -c "agent kill 1 tree" > /dev/null || fail tree-kill
sleep 1
w=$(agsh -c "agent wait 1"); echo "$w"
echo "$w" | grep -q "reason=Other" || fail "树根原因: $w"
i=$(agsh -c "agent info 2"); echo "$i"
echo "$i" | grep -q "reason=ParentKilled" || fail "级联原因: $i"
echo "$i" | grep -q "parent=0" || fail "僵尸子应已挂靠 init: $i"
# 兜底回收:宽限 10s 后僵尸代收
sleep 11
i=$(agsh -c "agent info 2" 2>&1); echo "$i"
echo "$i" | grep -q "error" || fail "超时僵尸应被兜底回收: $i"
# 孤儿挂靠:agent 生成 agent,parent agent 被普通 kill,子存活挂靠 init
out=$(agsh -c "agent spawn /agents/parent") || fail spawn-parent-agent
echo "$out" | grep -q "spawned aid=3" || fail "parent agent: $out"
sleep 1
i=$(agsh -c "agent info 4"); echo "$i"
echo "$i" | grep -q "parent=3" || fail "agent 生成的子应挂父: $i"
echo "$i" | grep -q "cpu_ms=1000" || fail "无声明继承默认: $i"
agsh -c "agent kill 3" > /dev/null || fail kill-orphan-parent
w=$(agsh -c "agent wait 3"); echo "$w"
sleep 1
i=$(agsh -c "agent info 4"); echo "$i"
echo "$i" | grep -q "parent=0" || fail "孤儿应挂靠 init: $i"
echo "$i" | grep -q "state=Running" || fail "孤儿应存活: $i"
agsh -c "agent kill 4" > /dev/null || fail
agsh -c "agent kill 5" > /dev/null || fail
echo "TEST-RESULT pass family"
