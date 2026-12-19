#!/bin/sh
# 线 1 回归:带 GPT 分区表但没有 RONGOS_DATA/DATA 分区的 virtio 整盘(/dev/vda)不得被 init.sh 格式化;
# 没有持久盘时应用层不启动。
fail() { echo "TEST-RESULT fail vda_gpt_nolabel: $1"; exit 1; }
if grep -q " /var/lib/rongos " /proc/mounts; then fail "/var/lib/rongos 不应被挂载: $(cat /proc/mounts)"; fi
if ps | grep -q '[f]actoryd'; then fail "无持久盘时 factoryd 不应启动"; fi
echo "TEST-RESULT pass vda_gpt_nolabel"
