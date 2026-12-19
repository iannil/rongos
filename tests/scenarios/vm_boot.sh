#!/bin/sh
# 线 1 场景:虚拟机镜像冷启(qcow2 与 OVA 内 VMDK 共用;x86_64 与 aarch64 共用)。
# 判据:UEFI、磁盘控制器与网卡被内核识别、DHCP 取到地址、应用层就绪。
fail() { echo "TEST-RESULT fail vm_boot: $1"; exit 1; }
test -d /sys/firmware/efi || fail "非 UEFI 启动"
grep -q " /var/lib/rongos ext4 " /proc/mounts || fail "DATA 未以 ext4 挂载: $(cat /proc/mounts)"
DISK_LINE=$(dmesg | grep -E 'virtio_blk|ahci |nvme ' | head -2)
# 网卡:看非 lo 接口绑定的驱动(/sys/class/net/<if>/device/driver 的链接目标末段),不靠 dmesg 字符串——
# virtio_net 探测时不打横幅,aarch64 内核也没有 e1000e;旧写法在 x86 那格只是碰巧命中了无关的 e1000e 驱动初始化横幅。
NIC_IF=$(ls /sys/class/net | grep -v '^lo$' | head -1)
NIC_LINE=$(ls -l "/sys/class/net/$NIC_IF/device/driver" 2>/dev/null | sed -n 's/.* -> .*\/\([^/]*\)$/\1/p')
echo "DISK: $DISK_LINE"
echo "NIC: $NIC_LINE ($NIC_IF)"
[ -n "$DISK_LINE" ] || fail "启动日志里看不到磁盘控制器"
[ -n "$NIC_LINE" ] || fail "没有绑定驱动的非 lo 网卡"
ifconfig | grep "inet addr:" | grep -v "127.0.0.1" | grep -q . || fail "未获取到 DHCP IPv4 地址"
[ -S /run/rongos/agentd.sock ] || fail "agentd 未就绪"
[ -S /run/rongos/factoryd.sock ] || fail "factoryd 未就绪"
agsh -c "agent ls" >/dev/null || fail "agsh agent ls 失败"
echo "TEST-RESULT pass vm_boot"
