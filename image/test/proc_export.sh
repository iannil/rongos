#!/bin/sh
# rongos_test=proc_export:验证 agentd 的 /proc/fs/agents 导出与 cgroup 配额文件。
# agsh 无 cat 等文件命令(Task 11 冒烟第 8 项),procfs/tmpfs 文件须由 shell 读取。
/agsh -c 'agent spawn /agents/echo -- probe'
sleep 1
echo '===== /proc/fs/agents/1 ====='
cat /proc/fs/agents/1
echo '===== /sys/fs/cgroup/agents/1/cpu.max ====='
cat /sys/fs/cgroup/agents/1/cpu.max
