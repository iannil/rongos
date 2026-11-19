#!/bin/sh
# 用法: run-qemu.sh <scenario> <log> [extra-grep-pattern]
set -eu
# 脱离仓库根调用也能找到 build/(内核与 initramfs 的相对路径基于仓库根)
cd "$(dirname "$0")/.."
SC="$1"; LOG="$2"; PATTERN="${3:-}"
# M3a:持久盘透传(存在才挂;deep_suspend 场景需要,其余场景无盘自动走 tmpfs)
DRIVE_ARG=""
if [ -f build/persist-disk.img ]; then
  DRIVE_ARG="-drive file=build/persist-disk.img,format=raw,if=virtio"
fi
rm -f "$LOG"
qemu-system-x86_64 -m 512M $DRIVE_ARG \
  -kernel build/bzImage -initrd build/initramfs.cpio.gz \
  -append "console=ttyS0 rongos_test=$SC panic=-1" \
  -display none -serial "file:$LOG" -no-reboot &
QPID=$!
i=0
while [ "$i" -lt 180 ]; do
  if grep -qF "TEST-RESULT" "$LOG" 2>/dev/null; then break; fi
  i=$((i+1)); sleep 1
done
# 尾部宽限:TEST-RESULT 之后 3s 内的串口行(如 agentd died / reboot)也要落日志;
# crash 场景 QEMU 可能已因 watchdog reboot + -no-reboot 自行退出,已退出则无需宽限,直接走判据
if kill -0 "$QPID" 2>/dev/null; then
  sleep 3
fi
kill "$QPID" 2>/dev/null || true
wait "$QPID" 2>/dev/null || true
# PATTERN 可能含 BRE 元字符(如 [aid=1 counter]),一律定长匹配
if grep -qF "TEST-RESULT pass" "$LOG" && { [ -z "$PATTERN" ] || grep -qF "$PATTERN" "$LOG"; }; then
  echo "PASS $SC"
else
  echo "FAIL $SC —— 串口日志尾部:"
  tail -40 "$LOG"
  exit 1
fi
