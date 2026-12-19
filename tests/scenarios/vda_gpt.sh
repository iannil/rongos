#!/bin/sh
# 线 1 回归:带 GPT 分区表的 virtio 整盘(/dev/vda)不得被 init.sh 当作 minix 持久盘格式化。
fail() { echo "TEST-RESULT fail vda_gpt: $1"; exit 1; }
grep -q " /var/lib/rongos ext4 " /proc/mounts || fail "/var/lib/rongos 未以 ext4 挂载: $(cat /proc/mounts)"
grep -q "^/dev/vda1 " /proc/mounts || fail "不是从 /dev/vda1 挂载: $(cat /proc/mounts)"
echo "TEST-RESULT pass vda_gpt"
