#!/bin/sh
# 线 1 场景:板卡镜像经 QEMU 直接内核引导冷启(squashfs 只读根 + DATA 挂载 + 应用层)。
# 不验证板卡引导器(规格 L1-10)。
fail() { echo "TEST-RESULT fail board_boot: $1"; exit 1; }
grep -q " / squashfs " /proc/mounts || fail "根不是 squashfs: $(head -3 /proc/mounts)"
grep -q " /var/lib/rongos ext4 " /proc/mounts || fail "DATA 未以 ext4 挂载: $(cat /proc/mounts)"
grep -q "^/dev/vda4 " /proc/mounts || fail "DATA 不是来自 /dev/vda4: $(cat /proc/mounts)"
grep -q " /etc tmpfs " /proc/mounts || fail "/etc 不是 tmpfs: $(cat /proc/mounts)"
grep -q " /var/log tmpfs " /proc/mounts || fail "/var/log 不是 tmpfs: $(cat /proc/mounts)"
grep -q " /tmp tmpfs " /proc/mounts || fail "/tmp 不是 tmpfs: $(cat /proc/mounts)"
[ -S /run/rongos/agentd.sock ] || fail "agentd 未就绪"
[ -S /run/rongos/factoryd.sock ] || fail "factoryd 未就绪"
[ -s /etc/rongos/toolsvc.token ] || fail "toolsvc 令牌未生成"
agsh -c "agent ls" >/dev/null || fail "agsh agent ls 失败"
factoryctl space ls >/dev/null || fail "factoryctl space ls 失败"
echo "TEST-RESULT pass board_boot"
