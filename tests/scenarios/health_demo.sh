#!/bin/sh
# M5 场景:health service agent 全链(mock 固定规则;spec M5 §3.4)。
# 判据(全部经 ABI 可观测面,零串口 grep——health stdout 进串口,场景脚本也在
# 串口流里,自 grep 不可行):
# ① health 已启动且在表(name=health)
# ② 处置①:memhog(RSS 必连涨过 8MiB)在 60s 内从表中消失(kill_tree 效果反证;
#    场景内无第二个 kill 调用方,init/agsh 均未动 memhog)
# ③ 处置②:counter(低 CPU 长运行)在 60s 内 SUSPENDED deep=1(场景内无第二个
#    deep 调用方,SUSPENDED deep=1 只能来自 health 的 suspend deep)
# ④ health 进程存活——pidof 不可用(实测偏离:agentd spawn.rs 的 execveat 把
#    argv[0] 定为入口文件路径 /agents/health/agent,全体 agent 的 comm/cmdline
#    基名恒为 "agent",与各 agent 名字无关);判据改经 ABI 可观测面反查:agent ls
#    里 health 条目的 pid 写入 /proc/<pid>/,kill -0 探活即"health 进程仍在"。
# ⑤ 盘面出清:counter 深档条目若残留持久盘,下一轮 make test 的 lifecycle 会因
#    scan_suspended adopt 挤占 aid 编号(spawned aid=1 锚点失守)——pass 前 kill
#    counter 直杀深档条目并同步删 entry.toml,出清自身全部盘面残留。
# 时序:health 5s 轮询;memhog 50ms/1MiB → 每 5s 轮 +~100MiB,3 采样窗(≈15s)
# 内 RSS 连涨超 8MiB 必成立(1024M guest 预算内);counter 低 CPU(500ms tick)
# cpu 占比 <10%,wall 近似 15s(3 轮)后 idle 规则必命中。
fail() { echo "TEST-RESULT fail health_demo: $1"; exit 1; }
i=0; while ! agsh -c "agent ls" | grep -q "name=health"; do
  i=$((i+1)); [ $i -gt 100 ] && fail "health 未启动"
  sleep 0.1
done
out=$(agsh -c "agent spawn /agents/memhog")
echo "$out" | grep -q "spawned" || fail "① spawn memhog: $out"
i=0
while agsh -c "agent ls" | grep -q "name=memhog"; do
  i=$((i+1)); [ $i -gt 60 ] && fail "① health 未处置 memhog(60s)"
  sleep 1
done
out=$(agsh -c "agent spawn /agents/counter")
echo "$out" | grep -q "spawned" || fail "② spawn counter: $out"
i=0
ok=""
while [ -z "$ok" ]; do
  info=$(agsh -c "agent ls" | grep "name=counter")
  case "$info" in *SUSPENDED*deep=1*) ok=1 ;; esac
  i=$((i+1)); [ $i -gt 60 ] && fail "② health 未深挂 counter(60s): $info"
  sleep 1
done
hp=$(agsh -c "agent ls" | grep "name=health" | sed -n 's/.*pid=\([0-9]*\).*/\1/p')
[ -n "$hp" ] || fail "③ health 条目无 pid"
kill -0 "$hp" 2>/dev/null || fail "③ health 进程不在(pid=$hp)"
# 出清(跨轮残留教训,实测 m5-test1 health_demo FAIL → m5-test2 lifecycle FAIL):
# counter 深档条目若残留持久盘,下一轮 make test 的 lifecycle 会因 scan_suspended
# adopt 挤占 aid 编号而 spawned aid=1 锚点失守;且旧条目被 adopt 后下一轮本场景
# ②判据会被旧 SUSPENDED deep=1 假阳性命中(测试变哑)。kill 对 SUSPENDED(DEEP)
# 条目是直杀(表内出清 + entry.toml 同步删除);memhog 无 entry(不协作,降级
# SIGSTOP 轻档,无盘面),health 自身无盘面——出清后盘上无任何 health_demo 残留。
# 出清失败必须 fail(否则毒性双向残留:下一轮 lifecycle 锚点 + 本场景假阳性)。
ca=$(agsh -c "agent ls" | grep "name=counter" | sed -n 's/^aid=\([0-9]*\) .*/\1/p')
if [ -n "$ca" ]; then
  agsh -c "agent kill $ca" > /dev/null || fail "⑤出清失败(aid=$ca)"
fi
echo "TEST-RESULT pass health_demo"
