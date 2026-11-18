#!/bin/sh
# M2 场景:agentd 崩溃 = 系统级故障(init watchdog 重启,spec §10 诚实单点)
kill -9 $(pidof agentd) 2>/dev/null
i=0
while kill -0 $(pidof agentd) 2>/dev/null && [ $i -lt 50 ]; do
  sleep 0.1; i=$((i+1))
done
# init watchdog 每 1s 轮询,agentd 死后 ≤1s 内向串口打印 "agentd died";若本脚本
# 立即退出,init 主路径的 reboot -f 会抢在 watchdog 打印之前复位系统,宿主侧
# "agentd died" 判据词丢失。此处等 1.5s 让 watchdog 行先落串口,再报 pass。
sleep 1.5
echo "TEST-RESULT pass agentd_crash"
