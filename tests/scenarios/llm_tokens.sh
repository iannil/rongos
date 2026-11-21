#!/bin/sh
# M3b 场景:LLM 网关 mock 全链(spec M3b §5)。
# ① llm-demo 成功扣账:预算 130,usage 固定 100+20 → 账本余 10(ledger.json 精确断言;
#    回复文本与 usage 行经串口人工可见,自动判据以账本数值为准——130-120=10 即
#    usage=100/20 的精确反证,与回复断言数学等价)
# ② llm-loop 预算链:预算 130 → tick1 过(余 10)→ tick2 透支(-110,末笔透支判据)
#    → tick3 被拒(余额≤0)→ exit(3) → wait 断言 reason=QuotaExceeded
# ③ llm-loop DEEP 存活链:预算 500 → tick1(380)→ suspend deep → 重启 →
#    info 仍 deep=1、账本盘上精确接续(380)→ resume → tick2 成功(260)→ 循环至耗尽 exit 3
# 单轮 llm-demo 首调余额恒>0,到不了拒绝判据——②③用协作循环 agent llm-loop(spec §5
# 场景②"同 aid 后续调用被拒"的同构实现)。
# 记号文件以点开头(scan_suspended 拒绝非数字目录名);阶段二 pass 前清除
# (M3a Task 8 D1 教训:持久盘跨 make test 存活,残留记号会误入阶段二)。
fail() { echo "TEST-RESULT fail llm_tokens: $1"; exit 1; }
AID_FILE=/var/lib/rongos/agents/.llm_tokens_aid
LEDGER=/var/lib/rongos/gateway/ledger.json
if [ ! -f "$AID_FILE" ]; then
  # —— 阶段一 ——
  # 隔离:持久盘跨场景/跨 make test 残留会同时污染两处——①gateway 账本(deep_suspend
  # 等场景留过户头 → 本场景 Register 撞"已有户头"幂等忽略,预算断言失真)②agentd
  # checkpoint 目录(DEEP 残留被 scan_suspended 重建,挤占 aid 编号,spawned aid=N
  # 锚点漂移)。杀 gateway → 清账本+agents 目录 → watch 秒级拉起(gateway 启动先
  # 删旧 sock 再 bind),拿到确定性干净初始态(M3a Task 8 D1 同型教训:盘残留,
  # 标注不防内容残留)。
  kill $(pidof gateway) 2>/dev/null
  rm -f "$LEDGER"
  rm -rf /var/lib/rongos/agents
  rm -f /run/rongos/gateway.sock   # 陈旧 socket 一并出清(watch 拉起前完成,无竞态):后续 -S 轮询只见新 bind
  sync; mkdir -p /var/lib/rongos/agents
  while pidof gateway >/dev/null 2>&1; do sleep 0.1; done
  i=0; while ! pidof gateway >/dev/null 2>&1; do
    i=$((i+1)); [ "$i" -gt 100 ] && fail "gateway 未被 watch 拉起"
    sleep 0.1
  done
  # fix-now T6-15:bind→ready 固定窗改 sock 轮询(消最后一处固定窗;init.sh 同款 -S 判据)
  i=0; while [ ! -S /run/rongos/gateway.sock ]; do
    i=$((i+1)); [ "$i" -gt 100 ] && fail "gateway sock 未就绪"
    sleep 0.1
  done
  out=$(agsh -c "agent spawn /agents/llm-demo quota_tokens=130 -- hello")
  echo "$out" | grep -q "spawned aid=1" || fail "spawn: $out"
  w=$(agsh -c "agent wait 1"); echo "$w"
  echo "$w" | grep -q "code=0" || fail "① 应 exit 0: $w"
  echo "$w" | grep -q "reason=Normal" || fail "① 原因: $w"
  grep -qF '"remaining":10' "$LEDGER" || fail "① 账本应余 10: $(cat $LEDGER)"

  out=$(agsh -c "agent spawn /agents/llm-loop quota_tokens=130")
  echo "$out" | grep -q "spawned aid=2" || fail "spawn2: $out"
  w=$(agsh -c "agent wait 2"); echo "$w"
  echo "$w" | grep -q "code=3" || fail "② 应 exit 3: $w"
  echo "$w" | grep -q "reason=QuotaExceeded" || fail "② 原因: $w"
  grep -qF '"remaining":-110' "$LEDGER" || fail "② 透支后应 -110: $(cat $LEDGER)"

  out=$(agsh -c "agent spawn /agents/llm-loop quota_tokens=500")
  echo "$out" | grep -q "spawned aid=3" || fail "spawn3: $out"
  # 确定性等 tick1 记账落盘(380)再深挂起:SIGUSR1 落在 tick1 调账后 500ms 睡眠窗
  # 内即可(checkpoint 记 tick=1;标志在 call 中途到达同样有效——消费点在睡眠后)。
  # 固定 sleep 无时钟保证:实测 Rosetta 下 sleep 1 落进 tick2 窗,账本已 260。
  i=0
  while ! grep -qF '"remaining":380' "$LEDGER" 2>/dev/null; do
    i=$((i+1)); [ "$i" -gt 200 ] && fail "tick1 未完成(等 380 超时): $(cat $LEDGER 2>/dev/null)"
    sleep 0.1
  done
  agsh -c "agent suspend 3 deep" > /dev/null || fail "suspend deep"
  sleep 1
  i=$(agsh -c "agent info 3")
  echo "$i" | grep -q "state=SUSPENDED deep=1" || fail "深档: $i"
  grep -qF '"remaining":380' "$LEDGER" || fail "③ tick1 后应 380: $(cat $LEDGER)"
  echo ok > "$AID_FILE"
  sync
  echo "TEST-RESULT SUSPEND-PHASE-OK"
  exit 0
fi
# —— 阶段二(重启后;gateway 账本与 checkpoint 均在持久盘上) ——
# resume 后 llm-loop 从 tick2 一路循环到余额耗尽 exit 3(4 次调用 × 500ms),
# wait 3 阻塞到退出,reason=QuotaExceeded 确定性成立;账本 260 断言先于 wait,
# tick2 一完成即命中,无竞态。
i=$(agsh -c "agent info 3")
echo "$i" | grep -q "state=SUSPENDED deep=1" || fail "重启后仍深档: $i"
grep -qF '"remaining":380' "$LEDGER" || fail "重启后账本应仍 380: $(cat $LEDGER)"
agsh -c "agent resume 3" > /dev/null || fail "resume"
i=$(agsh -c "agent info 3")
echo "$i" | grep -q "state=Running" || fail "resume 状态: $i"
# 确定性等 tick2 记账落盘(260)再断言:resume 需 re-exec + 首调用,Rosetta 下
# 耗时无上界保证,固定 sleep 2 可能抢跑;等不到 260 即 fail(判据不放松)。
i=0
while ! grep -qF '"remaining":260' "$LEDGER" 2>/dev/null; do
  i=$((i+1)); [ "$i" -gt 200 ] && fail "tick2 未完成(等 260 超时): $(cat $LEDGER 2>/dev/null)"
  sleep 0.1
done
grep -qF '"remaining":260' "$LEDGER" || fail "tick2 后应 260: $(cat $LEDGER)"
w=$(agsh -c "agent wait 3"); echo "$w"
echo "$w" | grep -q "reason=QuotaExceeded" || fail "③ 循环耗尽应 QuotaExceeded: $w"
rm -f "$AID_FILE"
echo "TEST-RESULT pass llm_tokens"
