#!/bin/sh
# 线 2 场景:D2-1a 离线冷启(aarch64 + hvf,不挂网卡;规格 §9.1、裁定 P-7)。
# 判据:agentd 与 gateway 的 socket 都在(底座全起来了)+ RONGOS_NL=on 把一句自然语言翻成命令
# 并执行成功,agent ls 里出现对应 agent。init 在有 rongos_test 时仍缺省 mock(L2-13),这里显式开 on 档。
fail() { echo "TEST-RESULT fail nl_hvf: $1"; exit 1; }
[ -S /run/rongos/agentd.sock ] || fail "agentd 未就绪"
[ -S /run/rongos/gateway.sock ] || fail "gateway 未就绪"
[ -f /run/rongos/models/system.ready ] || fail "系统槽未就绪"
export RONGOS_NL=on
out=$(agsh -c "起一个计数器" 2>&1); rc=$?
echo "$out"
[ "$rc" = 0 ] || fail "agsh 退出码 $rc: $out"
if echo "$out" | grep -qF "nl: 智能功能不可用"; then fail "on 档降级了: $out"; fi
cmd=$(printf '%s\n' "$out" | sed -n 's/^nl: \(agent spawn \/agents\/[a-z][a-z-]*\).*/\1/p' | head -1)
[ -n "$cmd" ] || fail "on 档没翻出 agent spawn 命令: $out"
name=$(printf '%s' "$cmd" | sed 's#.*/##')
i=0
while :; do
  ls_out=$(agsh -c "agent ls" 2>&1)
  if echo "$ls_out" | grep -q "name=$name"; then break; fi
  i=$((i+1))
  [ "$i" -gt 50 ] && fail "agent ls 里没有 $name: $ls_out"
  sleep 0.2
done
echo "TEST-RESULT pass nl_hvf"
