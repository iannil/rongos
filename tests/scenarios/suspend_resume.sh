#!/bin/sh
# M1 场景 2:counter 的轻量 suspend/resume(宿主端另断言 tick 6 存在)
fail() { echo "TEST-RESULT fail suspend_resume: $1"; exit 1; }
out=$(agsh -c "agent spawn /agents/counter") || fail spawn
echo "$out" | grep -q "spawned aid=1" || fail "spawn 输出: $out"
sleep 2
agsh -c "agent suspend 1" > /dev/null || fail suspend
i=$(agsh -c "agent info 1"); echo "$i" | grep -q "state=Suspended" || fail "suspend 状态: $i"
sleep 2
agsh -c "agent resume 1" > /dev/null || fail resume
i=$(agsh -c "agent info 1"); echo "$i" | grep -q "state=Running" || fail "resume 状态: $i"
sleep 2
agsh -c "agent kill 1" > /dev/null || fail kill
agsh -c "agent wait 1" > /dev/null || fail wait
echo "TEST-RESULT pass suspend_resume"
