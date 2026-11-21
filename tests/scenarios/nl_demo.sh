#!/bin/sh
# M5 场景:NL 入口确定性双轨(rongos_nl 缺省 mock;spec M5 §3.6)。
# ① mock 档命中映射表:NL→"agent spawn /agents/counter"→执行效果可断言(tick)
# ② mock 档未命中:固定降级提示字面(nl-mock: 智能功能不可用,确定性命令仍可用)
#    ——"nl: " 前缀 + 提示文案,测试判据取完整 "nl: 智能功能不可用,确定性命令仍可用"
# ③ 保留字 bypass:agent ls 照常(零回归——非 NL 路径零改动)
# ④ on 档降级路径:RONGOS_NL=on + 无模型盘 → agsh 交互(不可自动化,场景只测 mock;
#    on 档仅 make run-hvf/demo 人工验收(2026-11-21 终审 run-hvf on 档冒烟已过:nl 真实解析
#    spawned aid=2 + no-think 双保险实测,QEMU rc=0,台账记录)
fail() { echo "TEST-RESULT fail nl_demo: $1"; exit 1; }
out=$(agsh -c "起一个计数器")
echo "$out" # nl 回显上串口(run-qemu PATTERN 判据要求 "nl:" 在串口日志可 grep)
echo "$out" | grep -qF "nl: agent spawn /agents/counter" || fail "① 映射命中: $out"
sleep 1
i=$(agsh -c "agent ls")
echo "$i" | grep -q "name=counter" || fail "① 执行效果: $i"
out=$(agsh -c "帮我写一首诗")
echo "$out" # 同上:降级提示字面上串口
echo "$out" | grep -qF "nl: 智能功能不可用,确定性命令仍可用" || fail "② 降级提示: $out"
out=$(agsh -c "agent ls")
echo "$out" | grep -q "aid=" || fail "③ 保留字照常: $out"
echo "TEST-RESULT pass nl_demo"
