#!/bin/sh
# M1 场景 1:echo 完整生命周期 + /proc/fs/agents 导出
fail() { echo "TEST-RESULT fail lifecycle: $1"; exit 1; }
out=$(agsh -c "agent spawn /agents/echo -- hello-rongos") || fail spawn
echo "$out" | grep -q "spawned aid=1" || fail "spawn 输出: $out"
sleep 1
i=$(agsh -c "agent info 1") || fail "运行期 info"
echo "$i" | grep -q "state=Zombie" || fail "退出后未 wait 应为 Zombie: $i"
test -f /proc/fs/agents/1 || fail "proc 导出缺失"
ls /proc/fs/agents | grep -q "^1$" || fail "proc ls"
w=$(agsh -c "agent wait 1") || fail wait
echo "$w"
echo "$w" | grep -q "code=0" || fail "退出码: $w"
echo "$w" | grep -q "reason=Normal" || fail "原因: $w"
i=$(agsh -c "agent info 1" 2>&1)
echo "$i" | grep -q "error" || fail "回收后 info 应报错: $i"
test -f /proc/fs/agents/1 && fail "回收后 proc 文件应删除"
echo "TEST-RESULT pass lifecycle"
