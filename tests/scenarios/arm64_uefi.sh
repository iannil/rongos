#!/bin/sh
# 线 1 场景:aarch64 UEFI 虚拟机镜像冷启(AAVMF + virtio-blk + BOOTAA64.EFI)。
fail() { echo "TEST-RESULT fail arm64_uefi: $1"; exit 1; }
test -d /sys/firmware/efi || fail "非 UEFI 启动"
grep -q " /var/lib/rongos ext4 " /proc/mounts || fail "DATA 未以 ext4 挂载: $(cat /proc/mounts)"
grep -q "^/dev/vda2 " /proc/mounts || fail "DATA 不是来自 /dev/vda2: $(cat /proc/mounts)"
[ -S /run/rongos/agentd.sock ] || fail "agentd 未就绪"
[ -S /run/rongos/factoryd.sock ] || fail "factoryd 未就绪"
agsh -c "agent ls" >/dev/null || fail "agsh agent ls 失败"
echo "TEST-RESULT pass arm64_uefi"
