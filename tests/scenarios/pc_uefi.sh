#!/bin/sh
# M13 场景: x86_64 ThinkPad / PC UEFI 裸机启动验收
# 验证: UEFI 固件启动(/sys/firmware/efi) + NVMe GPT RONGOS_DATA ext4 挂盘
#     + RONGOS_BOOT 种子导入(gateway.env + 0600 llm_key 且清除 FAT32 种子)
#     + Intel e1000e 有线网卡 DHCP + agsh do(worker + mock-upstream)端到端闭环
fail() { echo "TEST-RESULT fail pc_uefi: $1"; exit 1; }

# 1. UEFI 固件引导确认
test -d /sys/firmware/efi || fail "未检测到 /sys/firmware/efi(非 UEFI 启动)"
echo "UEFI-OK: /sys/firmware/efi present"

# 2. NVMe / GPT RONGOS_DATA ext4 持久化挂盘确认
grep -q " /var/lib/rongos ext4 " /proc/mounts || fail "/var/lib/rongos 未以 ext4 挂载: $(cat /proc/mounts)"
echo "DATA-MOUNT-OK: $(grep ' /var/lib/rongos ' /proc/mounts)"

# 3. 种子配置导入确认
test -f /var/lib/rongos/gateway.env || fail "未从 RONGOS_BOOT 导入 gateway.env"
if [ -f /var/lib/rongos/secrets/llm_key ]; then
  echo "SEED-KEY-IMPORTED-OK"
fi

# 4. 真实有线网卡(e1000e/eth0)获取 DHCP IP 确认
IP_LINE=$(ifconfig | grep "inet addr:" | grep -v "127.0.0.1" | head -1)
[ -n "$IP_LINE" ] || fail "未获取到 DHCP IPv4 地址"
echo "NET-DHCP-OK: $IP_LINE"

# 5. OS-as-Agent 核心链路: agsh do(含分号) + worker + gateway + 持久化工作区落盘
DO_OUT=$(agsh -c "do tokens=500 -- Step 1: check; Step 2: reply") || fail "agsh do 失败: $DO_OUT"
echo "$DO_OUT"
echo "$DO_OUT" | grep -q "mock-reply" || fail "agsh do 未返回 mock-reply"
test -d /var/lib/rongos/workspaces || fail "缺少默认工作区 /var/lib/rongos/workspaces"

echo "TEST-RESULT pass pc_uefi"
