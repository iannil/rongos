#!/bin/sh
# M3a 场景:DEEP suspend 跨 QEMU 重启(双阶段;宿主 run-qemu.sh 以 restart-mark 续跑)。
# 阶段判定:.deep_suspend_aid 记号文件在持久盘上——存在即阶段二(重启后)。
# 续值判据(spec §5"tick 值 > suspend 前"的精确化):counter 落盘 payload 恒等于
# 已打印的最大 tick(counter 续值协议),resume 后首行 "resumed from tick N" 的 N
# 即挂起前最后 tick,宿主侧 grep "resumed from tick" 锁定该行。
# 记号文件以点开头,scan_suspended 的 parse::<Aid>() 拒绝非数字目录名——不干扰重建。
# 恢复口令:阶段一偶发失败可能残留孤儿记号(记号在而 entry 不在)→ 删 build/persist-disk.img 重建裸盘。
fail() { echo "TEST-RESULT fail deep_suspend: $1"; exit 1; }
AID_FILE=/var/lib/rongos/agents/.deep_suspend_aid
if [ ! -f "$AID_FILE" ]; then
  # —— 阶段一:spawn → ticks → suspend deep → 断言深档 → restart 标记 ——
  out=$(agsh -c "agent spawn /agents/counter")
  echo "$out" | grep -q "spawned aid=1" || fail "spawn: $out"
  echo 1 > "$AID_FILE"
  sleep 2   # tick 1..4(counter 500ms,首 tick 即刻;挂起前 ≥3 个 tick)
  agsh -c "agent suspend 1 deep" > /dev/null || fail "suspend deep"
  sleep 1   # 协作窗口:checkpoint+entry 落盘、进程终止
  i=$(agsh -c "agent info 1")
  echo "$i" | grep -q "state=SUSPENDED deep=1" || fail "深挂起状态: $i"
  echo "$i" | grep -q "pid=none" || fail "深挂起应无 pid: $i"
  test -f /var/lib/rongos/agents/1/checkpoint || fail "checkpoint 缺失"
  test -f /var/lib/rongos/agents/1/entry.toml || fail "entry.toml 缺失"
  sync
  echo "TEST-RESULT SUSPEND-PHASE-OK"
  exit 0
fi
# —— 阶段二(重启后;init 重调本脚本,盘上记号与 checkpoint 都在) ——
i=$(agsh -c "agent info 1")
echo "$i" | grep -q "state=SUSPENDED deep=1" || fail "重启后仍深档: $i"
agsh -c "agent resume 1" > /dev/null || fail "resume"
i=$(agsh -c "agent info 1")
echo "$i" | grep -q "state=Running" || fail "resume 状态: $i"
sleep 2   # counter 打 resumed from tick N + 续值 tick(串口宿主侧判据)
# 记号消费:pass 前清除,盘上不残留(持久盘跨 make test 存活,共享盘判据自包含;
# 缺此行则第二遍 make test 会误判入阶段二。resume 已出清 entry.toml,aid=1 目录
# 只剩 checkpoint(无 entry 即不重建),故下轮阶段一仍能 spawned aid=1)
rm -f "$AID_FILE"
echo "TEST-RESULT pass deep_suspend"
